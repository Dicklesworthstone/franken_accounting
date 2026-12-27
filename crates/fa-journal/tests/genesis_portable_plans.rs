//! Genesis scoped tokens, rehearsal, portable post plans, balancing plans, and replacement pair tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

/// fa-llx: `commit_plan` admits only whole-book tokens, so a token with a
/// scope caveat is refused a plan up front, even for an entry its caveat
/// admits, and nothing is written.
#[test]
fn a_scoped_token_is_refused_a_plan_it_could_never_commit() {
    let mut h = harness();
    let proposal = h.proposal(h.rent_legs(12_345), b"scoped-plan", EntryClass::ORIGINAL);
    let mut request = h.request(proposal.clone(), &["post"]);
    request.capability = Capability::embedded(PRINCIPAL, &["post"])
        .unwrap()
        .for_periods(&[h.march.as_str()])
        .unwrap();
    let basis = h.db.frontier().unwrap();
    let before_vertices = h.db.vertices().unwrap();
    let refusal = h.post_plan(request).unwrap_err();
    assert_eq!(refusal.code, "FA-REF-011");
    assert!(
        refusal
            .message
            .starts_with("the capability's `periods` caveat"),
        "{}",
        refusal.message
    );
    assert_eq!(h.db.frontier().unwrap(), basis);
    assert_eq!(h.db.vertices().unwrap(), before_vertices);
    h.post_plan(h.request(proposal, &["post"]))
        .expect("the same intent plans under a whole-book token");
}

/// fa-llx: a plan made under a whole-book token and presented with a scoped
/// token is refused by `commit_plan`'s whole-book admission; nothing is
/// recorded, and the planning token still commits it.
#[test]
fn a_scoped_token_cannot_commit_a_whole_book_plan() {
    let mut h = harness();
    let proposal = h.proposal(h.rent_legs(12_345), b"scoped-commit", EntryClass::ORIGINAL);
    let plan = h
        .post_plan(h.request(proposal, &["post"]))
        .expect("whole-book plan");
    let scoped = Capability::embedded(PRINCIPAL, &["post"])
        .unwrap()
        .for_periods(&[h.march.as_str()])
        .unwrap();
    let basis = h.db.frontier().unwrap();
    let refusal = h.publish_plan(plan.clone(), &scoped).unwrap_err();
    assert_eq!(refusal.code, "FA-REF-011");
    assert!(
        refusal
            .message
            .starts_with("the capability's `periods` caveat"),
        "{}",
        refusal.message
    );
    assert_eq!(h.db.frontier().unwrap(), basis, "nothing is recorded");
    let cvid = plan_certificate_vid(h.book.book_id, &plan.certificate().digest().unwrap());
    assert!(h.db.vertex(cvid).unwrap().is_none());
    let whole = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let posted = h
        .publish_plan(plan, &whole)
        .expect("the planning token commits it");
    assert_eq!(posted.recorded_at().0, basis.0 + 1);
}

/// Plan §15.3: an Agent-profile capability may rehearse a trunk post. The
/// rehearsal runs every posting law and writes nothing. Its plan binds the
/// Agent's capability, so the Agent's commit is still FA-REF-013, a Human's
/// is refused because it does not hold the proposal's principal, and a
/// direct post by the Agent is still FA-REF-013. Nothing is recorded by any
/// of them.
#[test]
fn an_agent_rehearses_a_trunk_post_that_commits_for_no_one() {
    let mut h = harness();
    let agent_vid = VId(31);
    let agent = fa_policy::Capability::new(
        agent_vid,
        fa_policy::Profile::Agent,
        &[fa_policy::Op::Read, fa_policy::Op::Post],
        PRINCIPAL,
    )
    .expect("an agent may hold post");
    let mut proposal = h.proposal(
        h.rent_legs(12_345),
        b"agent-rehearsal",
        EntryClass::ORIGINAL,
    );
    proposal.principal_ref = agent_vid;
    let request = PostRequest {
        proposal: proposal.clone(),
        approvals: Vec::new(),
        capability: agent.clone(),
        plan_certificate: None,
    };
    let basis = h.db.frontier().unwrap();
    let before_vertices = h.db.vertices().unwrap();
    let plan = h
        .post_plan(request.clone())
        .expect("an Agent rehearses a trunk post under every posting law");
    let hex = |bytes: &[u8; 32]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    eprintln!(
        "agent rehearsal: proposal {} effects {} basis {}",
        hex(&plan.certificate().proposal_digest),
        hex(&plan.certificate().effects_digest),
        plan.certificate().snapshot_seq.0
    );
    assert_eq!(plan.certificate().principal, agent_vid);
    assert_eq!(plan.certificate().snapshot_seq, basis);
    assert_eq!(
        h.db.frontier().unwrap(),
        basis,
        "the rehearsal writes nothing"
    );
    assert_eq!(h.db.vertices().unwrap(), before_vertices);

    let r = h.publish_plan(plan.clone(), &agent).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-013", exit::SAFETY), "{r}");
    assert!(r.fix.contains("--dry-run"), "{}", r.fix);
    let human = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let r = h.publish_plan(plan, &human).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-011", exit::SAFETY), "{r}");
    let r = h.post(request).unwrap_err();
    assert_eq!(r.code, "FA-REF-013", "{r}");
    assert_eq!(h.db.frontier().unwrap(), basis, "nothing was recorded");
    assert_eq!(h.db.vertices().unwrap(), before_vertices);

    // A rehearsal is not a weaker law: an unbalanced Agent intent is refused
    // exactly as a Human's is.
    let mut unbalanced = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 100)),
            LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 99)),
        ],
        b"agent-unbalanced",
        EntryClass::ORIGINAL,
    );
    unbalanced.principal_ref = agent_vid;
    let r = h
        .post_plan(PostRequest {
            proposal: unbalanced,
            approvals: Vec::new(),
            capability: agent,
            plan_certificate: None,
        })
        .unwrap_err();
    eprintln!("agent rehearsal: unbalanced -> {} {}", r.code, r.message);
    assert_ne!(
        r.code, "FA-REF-013",
        "the posting law refuses, not the profile: {r}"
    );
    assert_eq!(h.db.frontier().unwrap(), basis);
}

#[test]
fn required_rehearsal_accepts_only_authenticated_single_and_replacement_plans() {
    let mut h = harness();
    let mut request = h.request(
        h.proposal(
            h.rent_legs(100),
            b"required-single-plan",
            EntryClass::ORIGINAL,
        ),
        &["post"],
    );
    let capability = request.capability.clone().with_requires_dry_run();
    request.capability = capability.clone();
    let before = h.db.frontier().unwrap();
    let refusal = h.post(request.clone()).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", exit::SAFETY));
    assert_eq!(h.db.frontier().unwrap(), before);
    let mut arbitrary_certificate = request.clone();
    arbitrary_certificate.plan_certificate = Some(Oid([0xa5; 32]));
    let refusal = h.post(arbitrary_certificate).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", exit::SAFETY));
    assert!(refusal.message.contains("requires_dry_run"));
    assert_eq!(h.db.frontier().unwrap(), before);
    let plan = h.post_plan(request).unwrap();
    assert_eq!(h.db.frontier().unwrap(), before);
    let mut certificate = plan.certificate().clone();
    certificate.authentication[0] ^= 1;
    let forged = fa_intents::PostPlan::new(
        plan.intent().clone(),
        plan.prepared_entry().clone(),
        certificate,
    )
    .unwrap();
    let refusal = h.publish_plan(forged, &capability).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-034", exit::CONFLICT));
    assert_eq!(h.db.frontier().unwrap(), before);
    let posted = h.publish_plan(plan.clone(), &capability).unwrap();
    assert_eq!(posted.recorded_at().0, before.0 + 1);
    let certificate_vid =
        plan_certificate_vid(h.book.book_id, &plan.certificate().digest().unwrap());
    assert_eq!(
        h.db.vertex(certificate_vid).unwrap().unwrap().created_at,
        posted.recorded_at()
    );
    assert!(
        h.db.edge(edge_id(
            relation::CITES,
            posted.entry_ref().vid,
            certificate_vid
        ))
        .unwrap()
        .is_some()
    );
    let after = h.db.frontier().unwrap();
    assert_eq!(
        h.publish_plan(plan, &capability).unwrap().entry_ref(),
        posted.entry_ref()
    );
    assert_eq!(h.db.frontier().unwrap(), after);

    let (mut reversal, mut replacement) = h.planned_rent_correction(posted.entry_ref());
    reversal.capability = capability.clone();
    replacement.capability = capability.clone();
    let refusal = h
        .post_pair(reversal.clone(), replacement.clone())
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", exit::SAFETY));
    assert_eq!(h.db.frontier().unwrap(), after);
    let plan = h.replacement_plan(reversal, replacement).unwrap();
    assert_eq!(h.db.frontier().unwrap(), after);
    let corrupt_member = |member: &fa_intents::PostPlan| {
        let mut certificate = member.certificate().clone();
        certificate.authentication[0] ^= 1;
        fa_intents::PostPlan::new(
            member.intent().clone(),
            member.prepared_entry().clone(),
            certificate,
        )
        .unwrap()
    };
    let forged = fa_intents::ReplacementPlan::new(
        corrupt_member(plan.reversal()),
        corrupt_member(plan.replacement()),
    )
    .unwrap();
    let refusal = h.publish_replacement_plan(forged, &capability).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-034", exit::CONFLICT));
    assert_eq!(h.db.frontier().unwrap(), after);
    let pair = h
        .publish_replacement_plan(plan.clone(), &capability)
        .unwrap();
    assert_eq!(pair.0.recorded_at(), pair.1.recorded_at());
    assert_eq!(pair.0.recorded_at().0, after.0 + 1);
    let certificate_vid = plan_certificate_vid(h.book.book_id, &plan.certificate_digest().unwrap());
    for posted in [&pair.0, &pair.1] {
        let (entry, at) = read_entry(&h.db, posted.entry_ref().vid).unwrap().unwrap();
        assert!(
            entry.plan_certificate.is_none(),
            "graph evidence is not a native OID"
        );
        assert_eq!(at, posted.recorded_at());
        assert!(
            h.db.edge(edge_id(
                relation::CITES,
                posted.entry_ref().vid,
                certificate_vid
            ))
            .unwrap()
            .is_some()
        );
    }
    let after_pair = h.db.frontier().unwrap();
    let retry = h.publish_replacement_plan(plan, &capability).unwrap();
    assert_eq!(
        (retry.0.entry_ref(), retry.1.entry_ref()),
        (pair.0.entry_ref(), pair.1.entry_ref())
    );
    assert_eq!(h.db.frontier().unwrap(), after_pair);
}

#[test]
fn portable_post_plan_is_zero_write_and_retains_exact_evidence_with_its_entry() {
    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let proposal = h.proposal(h.rent_legs(12_345), b"portable-plan", EntryClass::ORIGINAL);
    let request = h.request(proposal.clone(), &["post"]);
    let basis = h.db.frontier().unwrap();
    let before_vertices = h.db.vertices().unwrap();
    let plan = h.post_plan(request).expect("full rehearsal admitted");
    assert_eq!(h.db.frontier().unwrap(), basis);
    assert_eq!(h.db.vertices().unwrap(), before_vertices);
    assert_eq!(plan.certificate().snapshot_seq, basis);
    assert_eq!(plan.certificate().period, h.march);
    assert_eq!(plan.proposal(), &proposal);
    assert_eq!(plan.intent().proposal(), &proposal);
    assert_eq!(
        plan.certificate().proposal_digest,
        proposal.proposal_digest().unwrap()
    );
    assert_eq!(
        plan.certificate().intent_digest,
        plan.intent().digest().unwrap()
    );
    let digest = plan.certificate().digest().unwrap();
    let cvid = plan_certificate_vid(h.book.book_id, &digest);
    assert!(
        h.db.vertex(cvid).unwrap().is_none(),
        "dry-run retains no graph record"
    );

    // Portable bytes preserve the original ciphertext/salt/nonce. Repeating
    // the same exact rehearsal at this basis is deterministic.
    let bytes = plan.canonical_bytes().unwrap();
    let decoded = fa_intents::PostPlan::decode(&bytes).unwrap();
    assert_eq!(decoded, plan);
    let repeat = h.post_plan(h.request(proposal.clone(), &["post"])).unwrap();
    assert_eq!(repeat, plan);
    let mut resealed = proposal;
    resealed.description = Erasable::seal(
        &"March rent".to_string(),
        None,
        &h.book.seal_key,
        [9; 32],
        [8; 24],
    );
    let resealed_intent = fa_intents::PostIntent::new(resealed, Vec::new()).unwrap();
    assert_ne!(
        resealed_intent.digest().unwrap(),
        plan.intent().digest().unwrap()
    );

    let posted = h
        .publish_plan(decoded, &capability)
        .expect("verified publication");
    assert!(matches!(posted, Posted::Committed { .. }));
    assert_eq!(posted.recorded_at().0, basis.0 + 1);
    let (entry, recorded_at) = read_entry(&h.db, posted.entry_ref().vid).unwrap().unwrap();
    assert_eq!(&entry, plan.prepared_entry());
    assert_eq!(recorded_at, posted.recorded_at());
    assert!(
        entry.plan_certificate.is_none(),
        "graph evidence is not a native OID"
    );
    let retained = h.db.vertex(cvid).unwrap().unwrap();
    assert_eq!(retained.created_at, posted.recorded_at());
    assert_eq!(
        fa_journal::rows::bytes(&retained, property::FA_PAYLOAD, "plan").unwrap(),
        bytes,
    );
    assert_eq!(
        fa_journal::rows::bytes(&retained, property::FA_DIGEST, "digest").unwrap(),
        digest,
    );
    let cites =
        h.db.edge(edge_id(relation::CITES, posted.entry_ref().vid, cvid))
            .unwrap()
            .unwrap();
    assert_eq!(cites.entry.created_at, posted.recorded_at());
    assert_eq!(
        (cites.entry.src, cites.entry.dst),
        (posted.entry_ref().vid, cvid)
    );
    let after = h.db.frontier().unwrap();
    let retry = h
        .publish_plan(plan.clone(), &capability)
        .expect("exact outcome retry");
    assert!(matches!(retry, Posted::AlreadyRecorded { .. }));
    assert_eq!(retry.entry_ref(), posted.entry_ref());
    assert_eq!(h.db.frontier().unwrap(), after);

    // The public raw-post boundary remains closed to arbitrary ObjectIds.
    let mut raw = h.request(
        h.proposal(h.rent_legs(1), b"fake-native-oid", EntryClass::ORIGINAL),
        &["post"],
    );
    raw.plan_certificate = Some(Oid(digest));
    assert_eq!(h.post(raw).unwrap_err().code, "FA-REF-102");
    assert_eq!(h.db.frontier().unwrap(), after);
}

#[test]
fn portable_post_plan_authentication_and_actual_effect_comparison_both_fail_closed() {
    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let proposal = h.proposal(h.rent_legs(1_000), b"plan-tamper", EntryClass::ORIGINAL);
    let plan = h.post_plan(h.request(proposal, &["post"])).unwrap();
    let before = h.db.frontier().unwrap();
    for damage in [
        "effects",
        "basis",
        "epoch",
        "period",
        "capability",
        "expiry",
        "tag",
    ] {
        let mut certificate = plan.certificate().clone();
        match damage {
            "effects" => certificate.effects_digest[0] ^= 1,
            "basis" => certificate.snapshot_seq.0 += 1,
            "epoch" => certificate.security_policy_epoch += 1,
            "period" => certificate.period = h.april.clone(),
            "capability" => certificate.capability_commitment[0] ^= 1,
            "expiry" => certificate.expires_at = Some(fgdb_types::CommitSeq(before.0 + 5)),
            "tag" => certificate.authentication[0] ^= 1,
            _ => unreachable!(),
        }
        let changed = fa_intents::PostPlan::new(
            plan.intent().clone(),
            plan.prepared_entry().clone(),
            certificate,
        )
        .unwrap();
        let refusal = h.publish_plan(changed, &capability).unwrap_err();
        assert_eq!(
            (refusal.code, refusal.exit),
            ("FA-REF-034", exit::CONFLICT),
            "{damage}"
        );
        assert_eq!(h.db.frontier().unwrap(), before, "{damage}");
    }

    // A test issuer holding the actual book key can make an authentic but
    // false effects claim. The kernel must still compare the native staged
    // transaction; verifying only the authentication tag would admit this.
    let mut certificate = plan.certificate().clone();
    certificate.effects_digest[0] ^= 1;
    let key = fgdb_crypto::derive_key("fa:post-plan-authentication-key:v1", &h.book.seal_key.0);
    certificate.authentication =
        fgdb_crypto::keyed_hash(&key, &certificate.authentication_bytes().unwrap()).0;
    let changed = fa_intents::PostPlan::new(
        plan.intent().clone(),
        plan.prepared_entry().clone(),
        certificate,
    )
    .unwrap();
    let refusal = h.publish_plan(changed, &capability).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-034", exit::CONFLICT));
    assert!(refusal.message.contains("native effects"), "{refusal}");
    assert_eq!(h.db.frontier().unwrap(), before);
    assert!(
        h.db.vertex(entry_vid(
            h.book.book_id,
            &PRINCIPAL.0.to_le_bytes(),
            b"plan-tamper"
        ))
        .unwrap()
        .is_none()
    );
}

#[test]
fn portable_post_plan_rejects_changed_intent_even_with_recomputed_public_digests() {
    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let proposal = h.proposal(h.rent_legs(1_000), b"plan-body", EntryClass::ORIGINAL);
    let plan = h.post_plan(h.request(proposal, &["post"])).unwrap();
    let before = h.db.frontier().unwrap();
    let mut proposal = plan.intent().proposal().clone();
    for leg in &mut proposal.legs {
        leg.amount.mantissa += 1;
    }
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    let intent = fa_intents::PostIntent::new(proposal.clone(), Vec::new()).unwrap();
    let entry = proposal.seal(Vec::new(), None).unwrap();
    let mut certificate = plan.certificate().clone();
    certificate.intent_digest = intent.digest().unwrap();
    certificate.proposal_digest = entry.proposal_digest;
    let forged = fa_intents::PostPlan::new(intent, entry, certificate).unwrap();
    let refusal = h.publish_plan(forged, &capability).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-034", exit::CONFLICT));
    assert!(
        refusal.message.contains("authenticated fields changed"),
        "{refusal}"
    );
    assert_eq!(h.db.frontier().unwrap(), before);
}

#[test]
fn portable_post_plan_invalidation_and_exact_retry_have_distinct_basis_rules() {
    for change in ["unrelated", "close", "epoch"] {
        let mut h = harness();
        let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
        let proposal = h.proposal(h.rent_legs(500), b"stale-plan", EntryClass::ORIGINAL);
        let plan = h.post_plan(h.request(proposal, &["post"])).unwrap();
        match change {
            "unrelated" => {
                h.post(h.request(h.invoice(100, b"other-entry"), &["post"]))
                    .unwrap();
            }
            "close" => {
                let march = h.march.clone();
                h.transition(&march, PeriodTransition::SoftClose, b"soft-close-plan")
                    .unwrap();
                h.transition(&march, PeriodTransition::Close, b"close-plan")
                    .unwrap();
            }
            "epoch" => {
                // A planted epoch change exercises stale-basis behavior
                // independently of the policy activation command's laws.
                let mut batch = fgdb::WriteBatch::new(relation::IN_BOOK);
                batch.set_vertex_property(
                    book_root(),
                    property::SECURITY_POLICY_EPOCH,
                    Some(CanonicalScalar::Int(1)),
                );
                h.write_raw(batch);
            }
            _ => unreachable!(),
        }
        let before = h.db.frontier().unwrap();
        let refusal = h.publish_plan(plan, &capability).unwrap_err();
        assert_eq!(
            (refusal.code, refusal.exit),
            ("FA-REF-034", exit::CONFLICT),
            "{change}"
        );
        assert_eq!(h.db.frontier().unwrap(), before, "{change}");
    }

    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let proposal = h.proposal(h.rent_legs(500), b"recorded-plan", EntryClass::ORIGINAL);
    let plan = h.post_plan(h.request(proposal, &["post"])).unwrap();
    // fa-1nx: pure metadata commits (e.g. a retained report Certificate) advance
    // the raw commit sequence without moving the accounting frontier, so they
    // must not invalidate an outstanding PostPlan.
    let mut cert_batch = fgdb::WriteBatch::new(relation::IN_BOOK);
    cert_batch.create_vertex(
        VId(0xDEAD_BEEF_CAFE_0001),
        vec![fa_model::symbols::label::CERTIFICATE],
        vec![(
            property::FA_DIGEST,
            CanonicalScalar::bytes(vec![0xAB; 32]).unwrap(),
        )],
    );
    h.write_raw(cert_batch);
    assert!(h.db.frontier().unwrap() > plan.certificate().snapshot_seq);
    let posted = h.publish_plan(plan.clone(), &capability).unwrap();
    assert!(matches!(posted, Posted::Committed { .. }));
    assert_eq!(
        posted.recorded_at().0,
        plan.certificate().snapshot_seq.0 + 2
    );
    h.post(h.request(h.invoice(100, b"after-plan"), &["post"]))
        .unwrap();
    let before = h.db.frontier().unwrap();
    let retry = h.publish_plan(plan, &capability).unwrap();
    assert!(matches!(retry, Posted::AlreadyRecorded { .. }));
    assert_eq!(retry.entry_ref(), posted.entry_ref());
    assert_eq!(retry.recorded_at(), posted.recorded_at());
    assert_eq!(h.db.frontier().unwrap(), before);
}

/// fa-ubrl: a clock observation between a plan and its commit changes nothing
/// a plan without a timed hold reviewed, so it does not invalidate the plan.
/// fad's timed loop journals one every second, so otherwise no saved plan
/// could be committed through a timed daemon. A timed hold's plan is still
/// invalidated: its deadline counts from the latest tick before it, and the
/// plan showed the deadline from the tick it was planned on. Planted: an
/// outcome claim that belongs to no observation still invalidates a plan.
#[test]
fn a_clock_observation_invalidates_only_a_plan_that_reads_the_clock() {
    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    h.tick(1_000, b"ubrl-anchor", 170);

    let proposal = h.proposal(h.rent_legs(500), b"ubrl-plain", EntryClass::ORIGINAL);
    let plan = h.post_plan(h.request(proposal, &["post"])).unwrap();
    h.tick(2_000, b"ubrl-after-plan-1", 171);
    h.tick(3_000, b"ubrl-after-plan-2", 172);
    let posted = h.publish_plan(plan.clone(), &capability).unwrap();
    assert!(matches!(posted, Posted::Committed { .. }));
    assert_eq!(
        posted.recorded_at().0,
        plan.certificate().snapshot_seq.0 + 3
    );
    // An exact retry after a later observation returns the recorded outcome.
    h.tick(4_000, b"ubrl-after-commit", 173);
    let before = h.db.frontier().unwrap();
    let retry = h.publish_plan(plan, &capability).unwrap();
    assert!(matches!(retry, Posted::AlreadyRecorded { .. }));
    assert_eq!(retry.entry_ref(), posted.entry_ref());
    assert_eq!(h.db.frontier().unwrap(), before);

    let mut timed = h.pending(h.rent_legs(700), b"ubrl-timed");
    timed.pending.as_mut().unwrap().timeout_ns = Some(60_000);
    let timed_plan = h.post_plan(h.request(timed, &["post"])).unwrap();
    h.tick(5_000, b"ubrl-after-timed-plan", 174);
    let before = h.db.frontier().unwrap();
    let refusal = h.publish_plan(timed_plan, &capability).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-034", exit::CONFLICT));
    // Refused by the basis check, not by the effects comparison: a moved
    // anchor changes neither the entry nor its staged effects.
    assert!(
        refusal
            .message
            .contains("no longer the current committed prefix"),
        "{refusal}"
    );
    assert_eq!(h.db.frontier().unwrap(), before);

    // A Posts resolution counts as reading the clock (its admission depends
    // on the hold not being due), even for a hold with no timeout.
    let hold = h
        .post(h.request(h.pending(h.rent_legs(300), b"ubrl-hold"), &["post"]))
        .unwrap()
        .entry_ref();
    let posts = h.resolution_posts(hold, h.rent_legs(300), vec![0, 1], b"ubrl-posts");
    let posts_plan = h.post_plan(h.request(posts, &["post"])).unwrap();
    h.tick(6_000, b"ubrl-after-posts-plan", 175);
    let before = h.db.frontier().unwrap();
    let refusal = h.publish_plan(posts_plan, &capability).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-034", exit::CONFLICT));
    assert_eq!(h.db.frontier().unwrap(), before);

    let proposal = h.proposal(h.rent_legs(900), b"ubrl-planted", EntryClass::ORIGINAL);
    let planted_plan = h.post_plan(h.request(proposal, &["post"])).unwrap();
    let mut claim = fgdb::WriteBatch::new(relation::IN_BOOK);
    claim.create_vertex(
        VId(0xDEAD_BEEF_CAFE_0002),
        vec![fa_model::symbols::label::INTENT_OUTCOME],
        vec![(
            property::FA_DIGEST,
            CanonicalScalar::bytes(vec![0xCD; 32]).unwrap(),
        )],
    );
    h.write_raw(claim);
    let before = h.db.frontier().unwrap();
    let refusal = h.publish_plan(planted_plan, &capability).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-034", exit::CONFLICT));
    assert_eq!(h.db.frontier().unwrap(), before);
}

/// fa-ubrl: a Replace plan tolerates a clock observation as a single plan
/// does, and so does its exact retry after another one.
#[test]
fn a_replacement_plan_commits_after_a_clock_observation() {
    let mut h = harness();
    h.tick(1_000, b"ubrl-pair-anchor", 176);
    let original = h
        .post(h.request(
            h.proposal(
                h.rent_legs(100),
                b"ubrl-pair-original",
                EntryClass::ORIGINAL,
            ),
            &["post"],
        ))
        .unwrap()
        .entry_ref();
    let (reversal, replacement) = h.planned_rent_correction(original);
    let capability = reversal.capability.clone();
    let plan = h.replacement_plan(reversal, replacement).unwrap();
    let snapshot = plan.reversal().certificate().snapshot_seq;
    h.tick(2_000, b"ubrl-pair-after-plan", 177);
    let (first, second) = h
        .publish_replacement_plan(plan.clone(), &capability)
        .unwrap();
    assert!(matches!(first, Posted::Committed { .. }));
    assert_eq!(first.recorded_at(), second.recorded_at());
    assert_eq!(first.recorded_at().0, snapshot.0 + 2);

    h.tick(3_000, b"ubrl-pair-after-commit", 178);
    let before = h.db.frontier().unwrap();
    let (again, again_second) = h.publish_replacement_plan(plan, &capability).unwrap();
    assert!(matches!(again, Posted::AlreadyRecorded { .. }));
    assert_eq!(again.entry_ref(), first.entry_ref());
    assert_eq!(again_second.entry_ref(), second.entry_ref());
    assert_eq!(h.db.frontier().unwrap(), before);
}

#[test]
fn portable_post_plan_cannot_claim_a_direct_post_or_changed_retaining_evidence() {
    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let proposal = h.proposal(
        h.rent_legs(500),
        b"direct-not-planned",
        EntryClass::ORIGINAL,
    );
    let plan = h.post_plan(h.request(proposal.clone(), &["post"])).unwrap();
    h.post(h.request(proposal, &["post"])).unwrap();
    let before = h.db.frontier().unwrap();
    assert_eq!(
        h.publish_plan(plan, &capability).unwrap_err().code,
        "FA-REF-034"
    );
    assert_eq!(h.db.frontier().unwrap(), before);

    for damage in ["payload", "digest", "book", "entry", "cites"] {
        let mut h = harness();
        let proposal = h.proposal(h.rent_legs(500), b"retention-damage", EntryClass::ORIGINAL);
        let plan = h.post_plan(h.request(proposal, &["post"])).unwrap();
        let posted = h.publish_plan(plan.clone(), &capability).unwrap();
        let cvid = plan_certificate_vid(h.book.book_id, &plan.certificate().digest().unwrap());
        let mut batch = fgdb::WriteBatch::new(relation::CITES);
        match damage {
            "payload" => {
                batch.set_vertex_property(cvid, property::FA_PAYLOAD, None);
            }
            "digest" => {
                batch.set_vertex_property(
                    cvid,
                    property::FA_DIGEST,
                    Some(CanonicalScalar::bytes(vec![0; 32]).unwrap()),
                );
            }
            "book" => {
                batch.set_vertex_property(
                    cvid,
                    property::BOOK_ID,
                    Some(CanonicalScalar::bytes(vec![0; 16]).unwrap()),
                );
            }
            "entry" => {
                batch.set_vertex_property(
                    posted.entry_ref().vid,
                    property::FA_DIGEST,
                    Some(CanonicalScalar::bytes(vec![0; 32]).unwrap()),
                );
            }
            "cites" => {
                batch.delete_edge(edge_id(relation::CITES, posted.entry_ref().vid, cvid));
            }
            _ => unreachable!(),
        }
        h.write_raw(batch);
        let before = h.db.frontier().unwrap();
        let refusal = h.publish_plan(plan, &capability).unwrap_err();
        assert_eq!(
            (refusal.code, refusal.exit),
            ("FA-REF-034", exit::CONFLICT),
            "{damage}"
        );
        assert_eq!(h.db.frontier().unwrap(), before, "{damage}");
    }
}

#[test]
fn portable_post_plan_never_grants_authority_or_revives_an_expired_capability() {
    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let proposal = h.proposal(h.rent_legs(500), b"plan-authority", EntryClass::ORIGINAL);
    let plan = h.post_plan(h.request(proposal, &["post"])).unwrap();
    let before = h.db.frontier().unwrap();
    let agent = Capability::new(
        PRINCIPAL,
        fa_policy::Profile::Agent,
        &[fa_policy::Op::Post],
        PRINCIPAL,
    )
    .unwrap();
    let refusal = h.publish_plan(plan.clone(), &agent).unwrap_err();
    assert_eq!(refusal.exit, exit::SAFETY, "{refusal}");
    let other = Capability::embedded(VId(99), &["post"]).unwrap();
    assert!(h.publish_plan(plan.clone(), &other).is_err());
    let changed_capability = capability.clone().with_ceiling(h.usd, 1_000).unwrap();
    assert_eq!(
        h.publish_plan(plan, &changed_capability).unwrap_err().code,
        "FA-REF-034"
    );
    assert_eq!(h.db.frontier().unwrap(), before);

    let expiring = capability.expiring_at(fgdb_types::CommitSeq(before.0 + 1));
    let mut request = h.request(
        h.proposal(h.rent_legs(500), b"plan-expiry", EntryClass::ORIGINAL),
        &["post"],
    );
    request.capability = expiring.clone();
    let plan = h.post_plan(request).unwrap();
    let posted = h.publish_plan(plan.clone(), &expiring).unwrap();
    let refusal = h.publish_plan(plan, &expiring).unwrap_err();
    assert!(refusal.message.contains("expired"), "{refusal}");
    assert_eq!(h.db.frontier().unwrap(), posted.recorded_at());
}

#[test]
fn portable_post_plans_cover_application_undo_and_target_derived_resolution_identities() {
    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let invoice = h
        .post(h.request(h.invoice(1_000, b"plan-invoice"), &["post"]))
        .unwrap()
        .entry_ref();
    let receipt = h.receipt(600, vec![settle(invoice, 0, h.usd, 600)], b"plan-receipt");
    let plan = h.post_plan(h.request(receipt, &["post"])).unwrap();
    assert_eq!(
        h.applied_to(invoice.vid, 0),
        0,
        "rehearsal leaves applied unchanged"
    );
    let receipt = h.publish_plan(plan, &capability).unwrap().entry_ref();
    assert_eq!(h.applied_to(invoice.vid, 0), 600);
    let reversal = h.reversal_of_entry(receipt, b"plan-unsettle");
    let plan = h.post_plan(h.request(reversal, &["post"])).unwrap();
    assert_eq!(
        h.applied_to(invoice.vid, 0),
        600,
        "undo rehearsal writes nothing"
    );
    let undone = h.publish_plan(plan.clone(), &capability).unwrap();
    assert_eq!(undone.entry_ref().vid, reversal_vid(receipt.vid));
    assert_eq!(h.applied_to(invoice.vid, 0), 0);
    assert_eq!(
        h.publish_plan(plan, &capability).unwrap().entry_ref(),
        undone.entry_ref()
    );

    let hold = h.pending(h.rent_legs(800), b"planned-hold");
    let plan = h.post_plan(h.request(hold, &["post"])).unwrap();
    let hold = h.publish_plan(plan, &capability).unwrap().entry_ref();
    let resolution = h.resolution_posts(hold, h.rent_legs(500), vec![0, 1], b"planned-resolution");
    let plan = h.post_plan(h.request(resolution, &["post"])).unwrap();
    assert!(h.db.vertex(resolution_vid(hold.vid)).unwrap().is_none());
    let resolved = h.publish_plan(plan.clone(), &capability).unwrap();
    assert_eq!(resolved.entry_ref().vid, resolution_vid(hold.vid));
    assert_eq!(
        h.publish_plan(plan, &capability).unwrap().entry_ref(),
        resolved.entry_ref()
    );
}

#[test]
fn portable_post_plan_retains_requested_and_resolved_balancing_legs() {
    let mut h = harness_configured(
        Vec::new(),
        None,
        Some(BalanceLimit {
            lower: Some(-700),
            upper: None,
            scope: LimitScope::Lifetime,
        }),
    );
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let proposal = balancing_proposal(
        h.proposal(h.rent_legs(1_000), b"plan-balancing", EntryClass::ORIGINAL),
        1,
    )
    .unwrap();
    let basis = h.db.frontier().unwrap();
    let cell = h.db.vertex(limit_cell_vid(h.cash)).unwrap().unwrap();
    let plan = h.post_plan(h.request(proposal.clone(), &["post"])).unwrap();
    assert_eq!(plan.intent().proposal().legs[0].amount.mantissa, 1_000);
    assert_eq!(plan.proposal().legs[0].amount.mantissa, 700);
    assert_eq!(plan.proposal().legs[1].amount.mantissa, 700);
    assert_ne!(
        plan.intent().proposal().proposal_digest().unwrap(),
        plan.certificate().proposal_digest
    );
    assert_eq!(h.db.frontier().unwrap(), basis);
    assert_eq!(h.db.vertex(limit_cell_vid(h.cash)).unwrap().unwrap(), cell);
    let wire = plan.canonical_bytes().unwrap();
    let plan = fa_intents::PostPlan::decode(&wire).unwrap();
    let posted = h.publish_plan(plan.clone(), &capability).unwrap();
    let (entry, _) = read_entry(&h.db, posted.entry_ref().vid).unwrap().unwrap();
    assert_eq!(entry.proposal.legs[0].amount.mantissa, 700);
    let retry = h.publish_plan(plan, &capability).unwrap();
    assert_eq!(retry.entry_ref(), posted.entry_ref());
    assert_eq!(h.db.frontier().unwrap(), posted.recorded_at());

    // The retained request remains retryable through ordinary posting even
    // after its first execution consumed the entire available amount.
    let retry = h.post(h.request(proposal, &["post"])).unwrap();
    assert!(matches!(retry, Posted::AlreadyRecorded { .. }));
    assert_eq!(retry.entry_ref(), posted.entry_ref());
    for (requested, leg) in [(999, 1), (1_000, 0)] {
        let changed = balancing_proposal(
            h.proposal(
                h.rent_legs(requested),
                b"plan-balancing",
                EntryClass::ORIGINAL,
            ),
            leg,
        )
        .unwrap();
        let refusal = h.post(h.request(changed, &["post"])).unwrap_err();
        assert_eq!(refusal.code, "FA-REF-032", "{refusal}");
    }
    assert_eq!(h.db.frontier().unwrap(), posted.recorded_at());
}

#[test]
fn balancing_post_plan_refuses_changed_availability_and_replans_exactly() {
    let mut h = harness_configured(
        Vec::new(),
        None,
        Some(BalanceLimit {
            lower: Some(-700),
            upper: None,
            scope: LimitScope::Lifetime,
        }),
    );
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let proposal = balancing_proposal(
        h.proposal(
            h.rent_legs(1_000),
            b"changing-balancing",
            EntryClass::ORIGINAL,
        ),
        1,
    )
    .unwrap();
    let plan = h.post_plan(h.request(proposal.clone(), &["post"])).unwrap();
    assert_eq!(plan.proposal().legs[1].amount.mantissa, 700);
    h.post(h.request(
        h.proposal(h.rent_legs(100), b"intervening-spend", EntryClass::ORIGINAL),
        &["post"],
    ))
    .unwrap();
    let basis = h.db.frontier().unwrap();
    let cell = h.db.vertex(limit_cell_vid(h.cash)).unwrap().unwrap();
    let refusal = h.publish_plan(plan, &capability).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-034", exit::CONFLICT));
    assert_eq!(h.db.frontier().unwrap(), basis);
    assert_eq!(h.db.vertex(limit_cell_vid(h.cash)).unwrap().unwrap(), cell);

    let plan = h.post_plan(h.request(proposal, &["post"])).unwrap();
    assert_eq!(plan.intent().proposal().legs[1].amount.mantissa, 1_000);
    assert_eq!(plan.proposal().legs[1].amount.mantissa, 600);
    let posted = h.publish_plan(plan, &capability).unwrap();
    let (entry, _) = read_entry(&h.db, posted.entry_ref().vid).unwrap().unwrap();
    assert_eq!(entry.proposal.legs[1].amount.mantissa, 600);

    // An exhausted allowance refuses; saturation cannot create a zero entry.
    let basis = h.db.frontier().unwrap();
    let cell = h.db.vertex(limit_cell_vid(h.cash)).unwrap().unwrap();
    let proposal = balancing_proposal(
        h.proposal(h.rent_legs(1), b"empty-balancing", EntryClass::ORIGINAL),
        1,
    )
    .unwrap();
    let refusal = h.post_plan(h.request(proposal, &["post"])).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-090", exit::REFUSAL));
    assert_eq!(h.db.frontier().unwrap(), basis);
    assert_eq!(h.db.vertex(limit_cell_vid(h.cash)).unwrap().unwrap(), cell);
}

#[test]
fn balancing_post_plan_requires_approval_of_the_resolved_effects() {
    let mut h = harness_configured(
        Vec::new(),
        None,
        Some(BalanceLimit {
            lower: Some(-700),
            upper: None,
            scope: LimitScope::Lifetime,
        }),
    );
    let march = h.march.clone();
    h.transition(&march, PeriodTransition::Close, b"close-balancing-approval")
        .unwrap();
    let capability = Capability::embedded(PRINCIPAL, &["post", "post_closed"]).unwrap();
    let proposal = balancing_proposal(
        h.proposal(
            h.rent_legs(1_000),
            b"approved-balancing",
            EntryClass::ADJUSTING,
        ),
        1,
    )
    .unwrap();
    let wrong_approval = h.approve_transition(proposal.proposal_digest().unwrap());
    let mut request = h.request(proposal.clone(), &["post", "post_closed"]);
    request.approvals = vec![wrong_approval];
    let basis = h.db.frontier().unwrap();
    let cell = h.db.vertex(limit_cell_vid(h.cash)).unwrap().unwrap();
    let refusal = h.post_plan(request.clone()).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-016", exit::SAFETY));
    assert_eq!(h.db.frontier().unwrap(), basis);
    assert_eq!(h.db.vertex(limit_cell_vid(h.cash)).unwrap().unwrap(), cell);

    let mut resolved = proposal;
    resolved.legs = h.rent_legs(700);
    resolved.unit_totals = EntryPayload::fold_unit_totals(&resolved.legs).unwrap();
    let approval = h.approve_transition(resolved.proposal_digest().unwrap());
    request.approvals = vec![approval];
    let plan = h.post_plan(request).unwrap();
    assert_eq!(plan.proposal(), &resolved);
    assert_eq!(plan.approvals(), &[approval]);
    let posted = h.publish_plan(plan, &capability).unwrap();
    let (entry, _) = read_entry(&h.db, posted.entry_ref().vid).unwrap().unwrap();
    assert_eq!(entry.proposal, resolved);
    assert_eq!(entry.approvals, vec![approval]);
}

#[test]
fn balancing_review_manual_assertion_binds_actual_movement_not_requested_amount() {
    let mut h = harness_configured(
        Vec::new(),
        None,
        Some(BalanceLimit {
            lower: Some(-700),
            upper: None,
            scope: LimitScope::Lifetime,
        }),
    );
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let mut proposal = balancing_proposal(
        h.proposal(
            h.rent_legs(1_000),
            b"reviewed-capped-assertion",
            EntryClass::ORIGINAL,
        ),
        1,
    )
    .unwrap();
    proposal.evidence.clear();
    let basis = h.db.frontier().unwrap();
    let cell = h.db.vertex(limit_cell_vid(h.cash)).unwrap().unwrap();
    let purposes = h.ctx();
    let resolved = fa_journal::limit::review_balancing(
        &mut h.db,
        &purposes,
        &h.book,
        proposal.clone(),
        capability.clone(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(resolved.legs[0].amount.mantissa, 700);
    assert_eq!(resolved.legs[1].amount.mantissa, 700);
    assert_eq!(
        fa_journal::limit::request_form(&resolved).unwrap(),
        Some(proposal.clone())
    );
    assert_eq!(h.db.frontier().unwrap(), basis);
    assert_eq!(h.db.vertex(limit_cell_vid(h.cash)).unwrap().unwrap(), cell);

    // An assertion over the requested 1,000 is a different claim from the
    // actual 700 movement. Neither direct posting nor planning may use it.
    h.assert_manually(
        PRINCIPAL,
        &proposal,
        1,
        h.statement("Synthetic requested movement has no issued document", 71),
    )
    .unwrap();
    let before = h.db.frontier().unwrap();
    for planned in [false, true] {
        let request = h.request(proposal.clone(), &["post"]);
        let refusal = if planned {
            h.post_plan(request).unwrap_err()
        } else {
            h.post(request).unwrap_err()
        };
        assert_eq!(
            (refusal.code, refusal.exit),
            ("FA-REF-080", exit::REFUSAL),
            "{refusal}"
        );
        assert_eq!(h.db.frontier().unwrap(), before);
        assert_eq!(h.db.vertex(limit_cell_vid(h.cash)).unwrap().unwrap(), cell);
    }

    // Recording the actual reviewed claim does not change availability. The
    // original request remains portable, and the posted proposal is exactly
    // the one the preparer asserted, not the larger requested movement.
    h.assert_manually(
        PRINCIPAL,
        &resolved,
        1,
        h.statement("Synthetic actual movement has no issued document", 72),
    )
    .unwrap();
    let plan = h.post_plan(h.request(proposal, &["post"])).unwrap();
    assert_eq!(plan.proposal(), &resolved);
    let posted = h.publish_plan(plan.clone(), &capability).unwrap();
    let (entry, _) = read_entry(&h.db, posted.entry_ref().vid).unwrap().unwrap();
    assert_eq!(entry.proposal, resolved);
    assert_eq!(
        h.publish_plan(plan, &capability).unwrap().entry_ref(),
        posted.entry_ref()
    );
    assert_eq!(h.db.frontier().unwrap(), posted.recorded_at());
}

#[test]
fn portable_post_plan_preserves_scheduled_reversal_and_cancellation_digests() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let proposal = with_auto_reverse(
        h.proposal(h.rent_legs(100), b"planned-accrual", EntryClass::ADJUSTING),
        DateDay::from_ymd(2026, 4, 1).unwrap(),
    );
    let plan = h.post_plan(h.request(proposal, &["post"])).unwrap();
    let basis = h.db.frontier().unwrap();
    assert_eq!(
        verify_schedules(&h.db, &h.book).unwrap().schedules_checked,
        0
    );
    let posted = h.publish_plan(plan, &capability).unwrap();
    assert_eq!(posted.recorded_at().0, basis.0 + 1);
    let schedule = schedule::decode_schedule(
        &h.db
            .vertex(fa_journal::rows::schedule_vid(posted.entry_ref().vid))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(schedule.target, posted.entry_ref());
    assert_eq!(schedule.recorded_at, posted.recorded_at());
    let verified = verify_schedules(&h.db, &h.book).unwrap();
    assert!(verified.is_green(), "{verified:?}");
    assert_eq!(verified.schedules_checked, 1);
    let reversal = h.reversal_of_entry(posted.entry_ref(), b"planned-manual-reversal");
    let plan = h.post_plan(h.request(reversal, &["post"])).unwrap();
    assert_eq!(verify_schedules(&h.db, &h.book).unwrap().cancelled, 0);
    h.publish_plan(plan, &capability).unwrap();
    let verified = verify_schedules(&h.db, &h.book).unwrap();
    assert!(verified.is_green(), "{verified:?}");
    assert_eq!(verified.cancelled, 1);
}

#[test]
fn portable_post_plan_requires_real_approvals_before_issuing_a_certificate() {
    let mut h = harness();
    let march = h.march.clone();
    h.transition(&march, PeriodTransition::Close, b"close-for-approved-plan")
        .unwrap();
    let capability = Capability::embedded(PRINCIPAL, &["post", "post_closed"]).unwrap();
    let proposal = h.proposal(h.rent_legs(100), b"approved-plan", EntryClass::ADJUSTING);
    let mut request = h.request(proposal.clone(), &["post", "post_closed"]);
    let before = h.db.frontier().unwrap();
    let refusal = h.post_plan(request.clone()).unwrap_err();
    assert_eq!(refusal.code, "FA-REF-012", "{refusal}");
    assert_eq!(
        h.db.frontier().unwrap(),
        before,
        "failed rehearsal records nothing"
    );
    let approval = h.approve_transition(proposal.proposal_digest().unwrap());
    request.approvals = vec![approval];
    let plan = h.post_plan(request).unwrap();
    assert_eq!(plan.approvals(), &[approval]);
    assert_eq!(plan.certificate().snapshot_seq, h.db.frontier().unwrap());
    let posted = h.publish_plan(plan.clone(), &capability).unwrap();
    let (entry, _) = read_entry(&h.db, posted.entry_ref().vid).unwrap().unwrap();
    assert_eq!(entry.approvals, vec![approval]);
    assert_eq!(
        h.publish_plan(plan, &capability).unwrap().entry_ref(),
        posted.entry_ref()
    );
}

#[test]
fn portable_post_plan_checks_revocation_before_fresh_commit_and_recorded_outcome() {
    for already_recorded in [false, true] {
        let mut h = harness();
        let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
        let proposal = h.proposal(h.rent_legs(100), b"revoked-plan", EntryClass::ORIGINAL);
        let plan = h.post_plan(h.request(proposal, &["post"])).unwrap();
        if already_recorded {
            h.publish_plan(plan.clone(), &capability).unwrap();
        }
        let revoke = RevocationRequest {
            capability: Capability::embedded(VId(99), &["issue_capability"]).unwrap(),
            revoked: capability.commitment().unwrap(),
            effective_date: h.day(),
            idempotency_key: b"revoke-plan-capability".to_vec(),
            description: Erasable::seal(
                &"revoke planning authority".to_string(),
                None,
                &h.book.seal_key,
                [17; 32],
                [18; 24],
            ),
        };
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async move { revoke_capability(db, &ctx, book, revoke).await })
            .expect("revocation kernel")
            .expect("capability revoked");
        let before = h.db.frontier().unwrap();
        let refusal = h.publish_plan(plan, &capability).unwrap_err();
        assert!(
            refusal.message.contains("revoked"),
            "{already_recorded}: {refusal}"
        );
        assert_eq!(h.db.frontier().unwrap(), before);
    }
}

#[test]
fn portable_post_plan_wire_refuses_new_versions_verbs_and_caller_envelope_oids() {
    let mut h = harness();
    let proposal = h.proposal(h.rent_legs(100), b"plan-wire", EntryClass::ORIGINAL);
    let plan = h.post_plan(h.request(proposal, &["post"])).unwrap();
    let bytes = plan.canonical_bytes().unwrap();
    for offset in [0, 13, 15] {
        let mut changed = bytes.clone();
        changed[offset] = 255;
        assert!(
            fa_intents::PostPlan::decode(&changed).is_err(),
            "plan offset {offset}"
        );
    }
    for end in [0, 13, 16, 20, bytes.len() / 2, bytes.len() - 1] {
        assert!(
            fa_intents::PostPlan::decode(&bytes[..end]).is_err(),
            "prefix {end}"
        );
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(fa_intents::PostPlan::decode(&trailing).is_err());
    let intent = plan.intent().canonical_bytes().unwrap();
    for offset in [10, 12, 14] {
        let mut changed = intent.clone();
        changed[offset] = 255;
        assert!(
            fa_intents::PostIntent::decode(&changed).is_err(),
            "intent offset {offset}"
        );
    }
    let envelope = plan
        .intent()
        .proposal()
        .clone()
        .seal(plan.approvals().to_vec(), Some(Oid([55; 32])))
        .unwrap();
    let mut wire = fa_model::Writer::new();
    wire.fixed(b"FA-INTENT\0")
        .u16(1)
        .u16(0)
        .u8(0)
        .bytes(&envelope.encode().unwrap());
    let refusal = fa_intents::PostIntent::decode(&wire.finish().unwrap()).unwrap_err();
    assert!(
        refusal.to_string().contains("caller cannot supply"),
        "{refusal}"
    );
}

#[test]
fn portable_post_plan_retry_rejects_later_versions_even_when_exact_bytes_are_restored() {
    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let proposal = h.proposal(h.rent_legs(100), b"restored-plan", EntryClass::ORIGINAL);
    let plan = h.post_plan(h.request(proposal, &["post"])).unwrap();
    let posted = h.publish_plan(plan.clone(), &capability).unwrap();
    let evid = posted.entry_ref().vid;
    let cvid = plan_certificate_vid(h.book.book_id, &plan.certificate().digest().unwrap());
    let eid = edge_id(relation::CITES, evid, cvid);
    let original_entry = h.db.vertex(evid).unwrap().unwrap();
    let original_certificate = h.db.vertex(cvid).unwrap().unwrap();
    let mut damage = fgdb::WriteBatch::new(relation::CITES);
    for vid in [evid, cvid] {
        damage.set_vertex_property(
            vid,
            property::FA_DIGEST,
            Some(CanonicalScalar::bytes(vec![0; 32]).unwrap()),
        );
    }
    damage.set_edge_property(
        eid,
        property::FA_DIGEST,
        Some(CanonicalScalar::bytes(vec![0; 32]).unwrap()),
    );
    h.write_raw(damage);
    let mut restore = fgdb::WriteBatch::new(relation::CITES);
    for row in [&original_entry, &original_certificate] {
        let digest = fa_journal::rows::prop(row, property::FA_DIGEST)
            .unwrap()
            .clone();
        restore.set_vertex_property(row.vid, property::FA_DIGEST, Some(digest));
    }
    restore.set_edge_property(eid, property::FA_DIGEST, None);
    h.write_raw(restore);
    let current_entry = h.db.vertex(evid).unwrap().unwrap();
    let current_certificate = h.db.vertex(cvid).unwrap().unwrap();
    let current_edge = h.db.edge(eid).unwrap().unwrap();
    assert_eq!(current_entry.props, original_entry.props);
    assert_eq!(current_certificate.props, original_certificate.props);
    assert!(current_entry.created_at > posted.recorded_at());
    assert!(current_certificate.created_at > posted.recorded_at());
    assert_eq!(current_entry.created_at, current_certificate.created_at);
    assert_eq!(current_edge.entry.created_at, current_entry.created_at);
    assert!(current_edge.props.is_empty());
    let before = h.db.frontier().unwrap();
    let refusal = h.publish_plan(plan, &capability).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-034", exit::CONFLICT));
    assert_eq!(h.db.frontier().unwrap(), before);
}

#[test]
fn portable_replacement_plan_is_zero_write_and_retains_one_atomic_pair_certificate() {
    let mut h = harness();
    let original = h
        .post(h.request(
            h.proposal(
                h.rent_legs(100),
                b"portable-pair-original",
                EntryClass::ORIGINAL,
            ),
            &["post"],
        ))
        .unwrap()
        .entry_ref();
    let (reversal, replacement) = h.planned_rent_correction(original);
    let capability = reversal.capability.clone();
    let basis = h.db.frontier().unwrap();
    let vertices = h.db.vertices().unwrap();
    let plan = h
        .replacement_plan(reversal.clone(), replacement.clone())
        .unwrap();
    assert_eq!(h.db.frontier().unwrap(), basis);
    assert_eq!(h.db.vertices().unwrap(), vertices);
    assert_eq!(
        h.replacement_plan(reversal.clone(), replacement.clone())
            .unwrap(),
        plan
    );
    // Only the reversal's native Entry bytes change. The replacement and
    // its own local effects stay identical, but the joint effects must bind
    // the changed first member as well as the final member's transaction.
    let mut changed_reversal = reversal;
    changed_reversal.proposal.description = h.statement("Reviewed correction reason", 219);
    let changed = h.replacement_plan(changed_reversal, replacement).unwrap();
    assert_eq!(
        changed.replacement().prepared_entry(),
        plan.replacement().prepared_entry()
    );
    assert_ne!(
        changed.reversal().prepared_entry(),
        plan.reversal().prepared_entry()
    );
    assert_ne!(
        changed.reversal().certificate().effects_digest,
        plan.reversal().certificate().effects_digest
    );
    let bytes = plan.canonical_bytes().unwrap();
    assert_eq!(fa_intents::ReplacementPlan::decode(&bytes).unwrap(), plan);
    assert_ne!(
        plan.certificate_digest().unwrap(),
        plan.reversal().certificate().digest().unwrap()
    );
    assert_eq!(plan.reversal().certificate().snapshot_seq, basis);
    assert_eq!(
        plan.reversal().certificate().effects_digest,
        plan.replacement().certificate().effects_digest
    );

    // A member carries a joint-domain authentication tag. Extracting either
    // syntactically valid PostPlan cannot publish half the reviewed change.
    for member in [plan.reversal(), plan.replacement()] {
        assert_eq!(
            h.publish_plan(member.clone(), &capability)
                .unwrap_err()
                .code,
            "FA-REF-034"
        );
        assert_eq!(h.db.frontier().unwrap(), basis);
    }
    for offset in [0, 16, 18] {
        let mut changed = bytes.clone();
        changed[offset] ^= 1;
        assert!(fa_intents::ReplacementPlan::decode(&changed).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(fa_intents::ReplacementPlan::decode(&trailing).is_err());
    assert!(
        fa_intents::ReplacementPlan::new(plan.replacement().clone(), plan.reversal().clone())
            .is_err()
    );

    let (first, second) = h
        .publish_replacement_plan(plan.clone(), &capability)
        .unwrap();
    assert!(matches!(first, Posted::Committed { .. }));
    assert!(matches!(second, Posted::Committed { .. }));
    assert_eq!(first.recorded_at(), second.recorded_at());
    assert_eq!(first.recorded_at().0, basis.0 + 1);
    let cvid = plan_certificate_vid(h.book.book_id, &plan.certificate_digest().unwrap());
    let certificate = h.db.vertex(cvid).unwrap().unwrap();
    assert_eq!(certificate.created_at, first.recorded_at());
    assert_eq!(
        fa_journal::rows::bytes(&certificate, property::FA_PAYLOAD, "plan").unwrap(),
        bytes
    );
    for (outcome, member) in [(&first, plan.reversal()), (&second, plan.replacement())] {
        let (stored, at) = read_entry(&h.db, outcome.entry_ref().vid).unwrap().unwrap();
        assert_eq!(&stored, member.prepared_entry());
        assert_eq!(at, first.recorded_at());
        let edge =
            h.db.edge(edge_id(relation::CITES, outcome.entry_ref().vid, cvid))
                .unwrap()
                .unwrap();
        assert_eq!(edge.entry.created_at, at);
    }
    // Later accounting activity invalidates an unpublished plan, but cannot
    // erase a complete original outcome after a lost acknowledgement.
    h.post(h.request(
        h.proposal(h.rent_legs(2), b"after-portable-pair", EntryClass::ORIGINAL),
        &["post"],
    ))
    .unwrap();
    let head = h.db.frontier().unwrap();
    let retry = h.publish_replacement_plan(plan, &capability).unwrap();
    for (actual, original) in [(&retry.0, &first), (&retry.1, &second)] {
        assert!(matches!(actual, Posted::AlreadyRecorded { .. }));
        assert_eq!(actual.entry_ref(), original.entry_ref());
        assert_eq!(actual.recorded_at(), original.recorded_at());
    }
    assert_eq!(h.db.frontier().unwrap(), head);
}

#[test]
fn portable_replacement_plan_authenticates_both_members_and_rechecks_actual_native_effects() {
    let mut h = harness();
    let original = h
        .post(h.request(
            h.proposal(
                h.rent_legs(100),
                b"pair-auth-original",
                EntryClass::ORIGINAL,
            ),
            &["post"],
        ))
        .unwrap()
        .entry_ref();
    let (reversal, replacement) = h.planned_rent_correction(original);
    let capability = reversal.capability.clone();
    let plan = h.replacement_plan(reversal, replacement).unwrap();
    let before = h.db.frontier().unwrap();
    let rebuild = |change: &dyn Fn(&mut fa_intents::PlanCertificate)| {
        let member = |m: &fa_intents::PostPlan| {
            let mut certificate = m.certificate().clone();
            change(&mut certificate);
            fa_intents::PostPlan::new(m.intent().clone(), m.prepared_entry().clone(), certificate)
                .unwrap()
        };
        fa_intents::ReplacementPlan::new(member(plan.reversal()), member(plan.replacement()))
            .unwrap()
    };
    for damage in ["effects", "basis", "epoch", "capability", "expiry", "tag"] {
        let changed = rebuild(&|certificate| match damage {
            "effects" => certificate.effects_digest[0] ^= 1,
            "basis" => certificate.snapshot_seq.0 += 1,
            "epoch" => certificate.security_policy_epoch += 1,
            "capability" => certificate.capability_commitment[0] ^= 1,
            "expiry" => certificate.expires_at = Some(fgdb_types::CommitSeq(before.0 + 5)),
            "tag" => certificate.authentication[0] ^= 1,
            _ => unreachable!(),
        });
        assert_eq!(
            h.publish_replacement_plan(changed, &capability)
                .unwrap_err()
                .code,
            "FA-REF-034",
            "{damage}"
        );
        assert_eq!(h.db.frontier().unwrap(), before);
    }
    for change_first in [true, false] {
        let change = |m: &fa_intents::PostPlan| {
            let mut certificate = m.certificate().clone();
            certificate.period = h.april.clone();
            fa_intents::PostPlan::new(m.intent().clone(), m.prepared_entry().clone(), certificate)
                .unwrap()
        };
        let changed = if change_first {
            fa_intents::ReplacementPlan::new(change(plan.reversal()), plan.replacement().clone())
        } else {
            fa_intents::ReplacementPlan::new(plan.reversal().clone(), change(plan.replacement()))
        }
        .unwrap();
        assert_eq!(
            h.publish_replacement_plan(changed, &capability)
                .unwrap_err()
                .code,
            "FA-REF-034"
        );
    }
    // Even an issuer with the book key cannot replace comparison against the
    // actual pair transaction with a false but authentically signed claim.
    let false_plan = rebuild(&|certificate| certificate.effects_digest[0] ^= 1);
    let key = fgdb_crypto::derive_key(
        "fa:replacement-plan-authentication-key:v1",
        &h.book.seal_key.0,
    );
    let tag = fgdb_crypto::keyed_hash(&key, &false_plan.authentication_bytes().unwrap()).0;
    let sign = |m: &fa_intents::PostPlan| {
        let mut certificate = m.certificate().clone();
        certificate.authentication = tag;
        fa_intents::PostPlan::new(m.intent().clone(), m.prepared_entry().clone(), certificate)
            .unwrap()
    };
    let changed = fa_intents::ReplacementPlan::new(
        sign(false_plan.reversal()),
        sign(false_plan.replacement()),
    )
    .unwrap();
    let refusal = h
        .publish_replacement_plan(changed, &capability)
        .unwrap_err();
    assert_eq!(refusal.code, "FA-REF-034");
    assert!(refusal.message.contains("native effects"), "{refusal}");
    assert_eq!(h.db.frontier().unwrap(), before);
    assert!(h.db.vertex(reversal_vid(original.vid)).unwrap().is_none());
    assert!(
        h.db.vertex(fa_journal::rows::replacement_vid(original.vid))
            .unwrap()
            .is_none()
    );
}

#[test]
fn portable_replacement_plan_reuses_settlement_capacity_only_inside_the_atomic_overlay() {
    let mut h = harness();
    let invoice = h
        .post(h.request(h.invoice(10_000, b"planned-pair-invoice"), &["post"]))
        .unwrap()
        .entry_ref();
    let applies = |amount| Settlement {
        target: invoice,
        ordinal: 0,
        amount: Amount::new(h.usd, amount),
    };
    let receipt_proposal = h.receipt(8_000, vec![applies(8_000)], b"planned-pair-receipt");
    let corrected = h.receipt(6_000, vec![applies(6_000)], b"planned-pair-corrected");
    let receipt = h
        .post(h.request(receipt_proposal, &["post"]))
        .unwrap()
        .entry_ref();
    let reversal = h.request(
        h.reversal_of_entry(receipt, b"planned-pair-undo"),
        &["post"],
    );
    let replacement = h.request(replacement_proposal(receipt, corrected), &["post"]);
    let capability = reversal.capability.clone();
    let before = h.db.frontier().unwrap();
    let plan = h.replacement_plan(reversal, replacement).unwrap();
    assert_eq!(h.applied_to(invoice.vid, 0), 8_000);
    assert_eq!(h.db.frontier().unwrap(), before);
    let (first, second) = h.publish_replacement_plan(plan, &capability).unwrap();
    assert_eq!(first.recorded_at(), second.recorded_at());
    assert_eq!(h.applied_to(invoice.vid, 0), 6_000);
    for (rel, source) in [
        (relation::UNSETTLES, first.entry_ref().vid),
        (relation::SETTLES, second.entry_ref().vid),
    ] {
        let edge =
            h.db.edge(edge_id(rel, leg_vid(source, 1), leg_vid(invoice.vid, 0)))
                .unwrap()
                .unwrap();
        assert_eq!(edge.entry.created_at, first.recorded_at());
    }
}

#[test]
fn portable_replacement_plan_requires_approvals_and_never_grants_agents_commit_authority() {
    let mut h = harness();
    let original = h
        .post(h.request(
            h.proposal(
                h.rent_legs(100),
                b"pair-authority-original",
                EntryClass::ORIGINAL,
            ),
            &["post"],
        ))
        .unwrap()
        .entry_ref();
    let (mut reversal, mut replacement) = h.planned_rent_correction(original);
    let agent = Capability::new(
        PRINCIPAL,
        fa_policy::Profile::Agent,
        &[fa_policy::Op::Post],
        PRINCIPAL,
    )
    .unwrap();
    reversal.capability = agent.clone();
    replacement.capability = agent.clone();
    let before = h.db.frontier().unwrap();
    let plan = h
        .replacement_plan(reversal.clone(), replacement.clone())
        .unwrap();
    assert_eq!(
        h.publish_replacement_plan(plan.clone(), &agent)
            .unwrap_err()
            .code,
        "FA-REF-013"
    );
    let human = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    assert_eq!(
        h.publish_replacement_plan(plan, &human).unwrap_err().code,
        "FA-REF-034"
    );
    assert_eq!(h.db.frontier().unwrap(), before);

    h.transition(
        &h.march.clone(),
        PeriodTransition::Close,
        b"planned-pair-close",
    )
    .unwrap();
    let capability = Capability::embedded(PRINCIPAL, &["post", "post_closed"]).unwrap();
    reversal.capability = capability.clone();
    replacement.capability = capability.clone();
    let before = h.db.frontier().unwrap();
    assert_eq!(
        h.replacement_plan(reversal.clone(), replacement.clone())
            .unwrap_err()
            .code,
        "FA-REF-012"
    );
    assert_eq!(h.db.frontier().unwrap(), before);
    replacement
        .approvals
        .push(h.approve_transition(replacement.proposal.proposal_digest().unwrap()));
    reversal
        .approvals
        .push(h.approve_transition(reversal.proposal.proposal_digest().unwrap()));
    let plan = h.replacement_plan(reversal, replacement).unwrap();
    assert_eq!(plan.reversal().approvals().len(), 1);
    assert_eq!(plan.replacement().approvals().len(), 1);
    // Removing either approval and rehashing all public fields cannot borrow
    // the authentic pair tag, including the optional reversal approval.
    for remove_first in [true, false] {
        let strip = |m: &fa_intents::PostPlan| {
            let intent =
                fa_intents::PostIntent::new(m.intent().proposal().clone(), Vec::new()).unwrap();
            let entry = m.proposal().clone().seal(Vec::new(), None).unwrap();
            let mut certificate = m.certificate().clone();
            certificate.intent_digest = intent.digest().unwrap();
            fa_intents::PostPlan::new(intent, entry, certificate).unwrap()
        };
        let changed = if remove_first {
            fa_intents::ReplacementPlan::new(strip(plan.reversal()), plan.replacement().clone())
        } else {
            fa_intents::ReplacementPlan::new(plan.reversal().clone(), strip(plan.replacement()))
        }
        .unwrap();
        let before = h.db.frontier().unwrap();
        assert_eq!(
            h.publish_replacement_plan(changed, &capability)
                .unwrap_err()
                .code,
            "FA-REF-034"
        );
        assert_eq!(h.db.frontier().unwrap(), before);
    }
    h.publish_replacement_plan(plan, &capability).unwrap();
}

#[test]
fn portable_replacement_plan_refuses_stale_basis_direct_outcomes_and_damaged_retention() {
    for damage in [
        "stale",
        "direct",
        "certificate",
        "reversal",
        "replacement",
        "first_cites",
        "second_cites",
    ] {
        let mut h = harness();
        let original = h
            .post(h.request(
                h.proposal(
                    h.rent_legs(100),
                    b"pair-retention-original",
                    EntryClass::ORIGINAL,
                ),
                &["post"],
            ))
            .unwrap()
            .entry_ref();
        let (reversal, replacement) = h.planned_rent_correction(original);
        let capability = reversal.capability.clone();
        let plan = h
            .replacement_plan(reversal.clone(), replacement.clone())
            .unwrap();
        if damage == "stale" {
            h.post(h.request(
                h.proposal(h.rent_legs(1), b"pair-stale-head", EntryClass::ORIGINAL),
                &["post"],
            ))
            .unwrap();
        } else if damage == "direct" {
            h.post_pair(reversal, replacement).unwrap();
        } else {
            let (first, second) = h
                .publish_replacement_plan(plan.clone(), &capability)
                .unwrap();
            let cvid = plan_certificate_vid(h.book.book_id, &plan.certificate_digest().unwrap());
            let mut batch = fgdb::WriteBatch::new(relation::CITES);
            let vertex = match damage {
                "certificate" => Some(cvid),
                "reversal" => Some(first.entry_ref().vid),
                "replacement" => Some(second.entry_ref().vid),
                _ => None,
            };
            if let Some(vid) = vertex {
                batch.set_vertex_property(
                    vid,
                    property::FA_DIGEST,
                    Some(CanonicalScalar::bytes(vec![0; 32]).unwrap()),
                );
            } else {
                let vid = if damage == "first_cites" {
                    first.entry_ref().vid
                } else {
                    second.entry_ref().vid
                };
                batch.delete_edge(edge_id(relation::CITES, vid, cvid));
            }
            h.write_raw(batch);
        }
        let head = h.db.frontier().unwrap();
        assert_eq!(
            h.publish_replacement_plan(plan, &capability)
                .unwrap_err()
                .code,
            "FA-REF-034",
            "{damage}"
        );
        assert_eq!(h.db.frontier().unwrap(), head, "{damage}");
        if damage == "stale" {
            assert!(h.db.vertex(reversal_vid(original.vid)).unwrap().is_none());
            assert!(
                h.db.vertex(fa_journal::rows::replacement_vid(original.vid))
                    .unwrap()
                    .is_none()
            );
        }
    }
}

#[test]
fn portable_replacement_plan_refuses_invalid_second_member_without_staging_a_public_half() {
    let mut h = harness();
    let original = h
        .post(h.request(
            h.proposal(
                h.rent_legs(100),
                b"pair-invalid-original",
                EntryClass::ORIGINAL,
            ),
            &["post"],
        ))
        .unwrap()
        .entry_ref();
    let (reversal, mut replacement) = h.planned_rent_correction(original);
    replacement.proposal.legs[1].amount = Amount::new(h.usd, 124);
    replacement.proposal.unit_totals =
        EntryPayload::fold_unit_totals(&replacement.proposal.legs).unwrap();
    let before = h.db.frontier().unwrap();
    let vertices = h.db.vertices().unwrap();
    assert_eq!(
        h.replacement_plan(reversal, replacement).unwrap_err().code,
        "FA-REF-001"
    );
    assert_eq!(h.db.frontier().unwrap(), before);
    assert_eq!(h.db.vertices().unwrap(), vertices);

    // An independently recorded reversal is legitimate history, but cannot
    // become half of a new atomic plan. Refuse it without diagnosing ledger
    // corruption or publishing the absent replacement.
    let (reversal, replacement) = h.planned_rent_correction(original);
    h.post(reversal.clone()).unwrap();
    let before = h.db.frontier().unwrap();
    let vertices = h.db.vertices().unwrap();
    let refusal = h.replacement_plan(reversal, replacement).unwrap_err();
    assert_eq!(refusal.exit, exit::CONFLICT, "{refusal}");
    assert_eq!(h.db.frontier().unwrap(), before);
    assert_eq!(h.db.vertices().unwrap(), vertices);
}

#[test]
fn replacement_pair_reuses_released_settlement_capacity_and_retains_its_evidence() {
    let mut h = harness();
    let invoice = h
        .post(h.request(h.invoice(10_000, b"pair-invoice"), &["post"]))
        .unwrap()
        .entry_ref();
    let applies = |amount| Settlement {
        target: invoice,
        ordinal: 0,
        amount: Amount::new(h.usd, amount),
    };
    let receipt_proposal = h.receipt(8_000, vec![applies(8_000)], b"pair-receipt");
    let corrected = h.receipt(6_000, vec![applies(6_000)], b"pair-corrected-receipt");
    let receipt = h
        .post(h.request(receipt_proposal, &["post"]))
        .unwrap()
        .entry_ref();
    assert_eq!(h.applied_to(invoice.vid, 0), 8_000);
    let reversal = h.request(
        h.reversal_of_entry(receipt, b"pair-undo-receipt"),
        &["post"],
    );
    let replacement = h.request(replacement_proposal(receipt, corrected), &["post"]);
    let (reversed, replaced) = h.post_pair(reversal, replacement).unwrap();
    assert_eq!(reversed.recorded_at(), replaced.recorded_at());
    assert_eq!(h.applied_to(invoice.vid, 0), 6_000);
    let invoice_leg = leg_vid(invoice.vid, 0);
    for (relation, source) in [
        (relation::UNSETTLES, leg_vid(reversed.entry_ref().vid, 1)),
        (relation::SETTLES, leg_vid(replaced.entry_ref().vid, 1)),
    ] {
        assert!(
            h.db.edge(edge_id(relation, source, invoice_leg))
                .unwrap()
                .is_some()
        );
    }
    let document = document_vid(&h.evidence[0].document_oid);
    assert!(
        h.db.edge(edge_id(
            relation::EVIDENCED_BY,
            replaced.entry_ref().vid,
            document
        ))
        .unwrap()
        .is_some()
    );
    let remaining = Settlement {
        target: invoice,
        ordinal: 0,
        amount: Amount::new(h.usd, 4_000),
    };
    h.post(h.request(
        h.receipt(4_000, vec![remaining], b"pair-final-receipt"),
        &["post"],
    ))
    .unwrap();
    assert_eq!(h.applied_to(invoice.vid, 0), 10_000);
}

#[test]
fn replacement_pair_updates_limited_cash_from_the_reversal_overlay() {
    let mut h = harness_configured(
        Vec::new(),
        None,
        Some(BalanceLimit {
            lower: Some(0),
            upper: None,
            scope: limit::LimitScope::Lifetime,
        }),
    );
    h.post(h.request(
        h.receipt(10_000, Vec::new(), b"pair-cash-funding"),
        &["post"],
    ))
    .unwrap();
    let target = h
        .post(h.request(
            h.proposal(h.rent_legs(8_000), b"pair-cash-spend", EntryClass::ORIGINAL),
            &["post"],
        ))
        .unwrap()
        .entry_ref();
    let cell = limit::limit_cell_vid(h.cash);
    let before =
        limit::LimitCell::decode_for(&h.db.vertex(cell).unwrap().unwrap(), h.cash).unwrap();
    assert_eq!(before.availability(Side::Debit).unwrap().0, 2_000);
    let reversal = h.request(
        h.reversal_of_entry(target, b"pair-cash-reversal"),
        &["post"],
    );
    let replacement = h.request(
        replacement_proposal(
            target,
            h.proposal(
                h.rent_legs(9_000),
                b"pair-cash-replacement",
                EntryClass::REPLACEMENT,
            ),
        ),
        &["post"],
    );
    let (reversed, replaced) = h.post_pair(reversal, replacement).unwrap();
    assert_eq!(reversed.recorded_at(), replaced.recorded_at());
    let after = limit::LimitCell::decode_for(&h.db.vertex(cell).unwrap().unwrap(), h.cash).unwrap();
    assert_eq!(after.generation, before.generation + 2);
    assert_eq!(
        (after.debits_posted, after.credits_posted),
        (18_000, 17_000)
    );
    assert_eq!(after.availability(Side::Debit).unwrap().0, 1_000);
    let head = h.db.frontier().unwrap();
    let refused = h
        .post(h.request(
            h.proposal(
                h.rent_legs(1_001),
                b"pair-cash-overdraft",
                EntryClass::ORIGINAL,
            ),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!(refused.code, "FA-REF-090", "{refused}");
    assert_eq!(h.db.frontier().unwrap(), head);
    h.post(h.request(
        h.proposal(h.rent_legs(1_000), b"pair-cash-exact", EntryClass::ORIGINAL),
        &["post"],
    ))
    .unwrap();
    let exhausted =
        limit::LimitCell::decode_for(&h.db.vertex(cell).unwrap().unwrap(), h.cash).unwrap();
    assert_eq!(exhausted.availability(Side::Debit).unwrap().0, 0);
}

#[test]
fn replacement_pair_retries_bind_both_proposals_and_approval_envelopes() {
    let mut h = harness();
    let target = h
        .post(h.request(
            h.proposal(
                h.rent_legs(100),
                b"pair-retry-original",
                EntryClass::ORIGINAL,
            ),
            &["post"],
        ))
        .unwrap()
        .entry_ref();
    let reversal = h.request(
        h.reversal_of_entry(target, b"pair-retry-reversal"),
        &["post"],
    );
    let replacement = h.request(
        replacement_proposal(
            target,
            h.proposal(
                h.rent_legs(125),
                b"pair-retry-replacement",
                EntryClass::REPLACEMENT,
            ),
        ),
        &["post"],
    );
    let (first_reversal, first_replacement) =
        h.post_pair(reversal.clone(), replacement.clone()).unwrap();
    assert_eq!(
        first_replacement.entry_ref().vid,
        fa_journal::rows::replacement_vid(target.vid)
    );
    let head = h.db.frontier().unwrap();
    let (retry_reversal, retry_replacement) =
        h.post_pair(reversal.clone(), replacement.clone()).unwrap();
    assert!(matches!(retry_reversal, Posted::AlreadyRecorded { .. }));
    assert!(matches!(retry_replacement, Posted::AlreadyRecorded { .. }));
    assert_eq!(retry_reversal.entry_ref(), first_reversal.entry_ref());
    assert_eq!(retry_replacement.entry_ref(), first_replacement.entry_ref());
    assert_eq!(
        retry_replacement.recorded_at(),
        first_replacement.recorded_at()
    );
    assert_eq!(h.db.frontier().unwrap(), head);

    // Re-sealing identical text changes prepared bytes, but the same
    // principal's semantic retry still returns the original pair.
    let mut resealed_reversal = reversal.clone();
    let mut resealed_replacement = replacement.clone();
    resealed_reversal.proposal.description = h.statement("March rent", 221);
    resealed_replacement.proposal.description = h.statement("March rent", 222);
    assert_ne!(
        resealed_reversal.proposal.proposal_digest().unwrap(),
        reversal.proposal.proposal_digest().unwrap()
    );
    assert_ne!(
        resealed_replacement.proposal.proposal_digest().unwrap(),
        replacement.proposal.proposal_digest().unwrap()
    );
    let (resealed_rev, resealed_rep) = h
        .post_pair(resealed_reversal, resealed_replacement)
        .unwrap();
    assert!(matches!(resealed_rev, Posted::AlreadyRecorded { .. }));
    assert!(matches!(resealed_rep, Posted::AlreadyRecorded { .. }));
    assert_eq!(resealed_rev.entry_ref(), first_reversal.entry_ref());
    assert_eq!(resealed_rep.entry_ref(), first_replacement.entry_ref());
    assert_eq!(resealed_rev.recorded_at(), first_reversal.recorded_at());
    assert_eq!(resealed_rep.recorded_at(), first_replacement.recorded_at());
    assert_eq!(h.db.frontier().unwrap(), head);

    let mut changed = replacement.clone();
    changed.proposal.idempotency_key = b"pair-retry-another-key".to_vec();
    assert_eq!(
        h.post_pair(reversal.clone(), changed).unwrap_err().exit,
        exit::CONFLICT
    );
    let mut changed = replacement.clone();
    changed.proposal.legs = h.rent_legs(126);
    changed.proposal.unit_totals = EntryPayload::fold_unit_totals(&changed.proposal.legs).unwrap();
    assert_eq!(
        h.post_pair(reversal.clone(), changed).unwrap_err().exit,
        exit::CONFLICT
    );
    let mut changed = reversal.clone();
    changed.proposal.supersession[0].reason_code = 2;
    assert_eq!(
        h.post_pair(changed, replacement.clone()).unwrap_err().exit,
        exit::CONFLICT
    );
    assert_eq!(h.db.frontier().unwrap(), head);

    for change_reversal in [true, false] {
        let mut rev = reversal.clone();
        let mut rep = replacement.clone();
        let request = if change_reversal { &mut rev } else { &mut rep };
        request
            .approvals
            .push(h.approve_transition(request.proposal.proposal_digest().unwrap()));
        let head = h.db.frontier().unwrap();
        assert_eq!(h.post_pair(rev, rep).unwrap_err().exit, exit::CONFLICT);
        assert_eq!(h.db.frontier().unwrap(), head);
    }
}

#[test]
fn replacement_pair_uses_its_actual_class_approval_digest_in_a_closed_period() {
    let mut h = harness();
    let target = h
        .post(h.request(
            h.proposal(
                h.rent_legs(100),
                b"pair-closed-original",
                EntryClass::ORIGINAL,
            ),
            &["post"],
        ))
        .unwrap()
        .entry_ref();
    h.transition(
        &h.march.clone(),
        PeriodTransition::Close,
        b"pair-close-march",
    )
    .unwrap();
    let reversal = h.request(
        h.reversal_of_entry(target, b"pair-closed-reversal"),
        &["post", "post_closed"],
    );
    let mut replacement = h.request(
        replacement_proposal(
            target,
            h.proposal(
                h.rent_legs(125),
                b"pair-closed-replacement",
                EntryClass::REPLACEMENT,
            ),
        ),
        &["post", "post_closed"],
    );
    let head = h.db.frontier().unwrap();
    assert_eq!(
        h.post_pair(reversal.clone(), replacement.clone())
            .unwrap_err()
            .code,
        "FA-REF-012"
    );
    assert_eq!(h.db.frontier().unwrap(), head);
    assert!(h.db.vertex(reversal_vid(target.vid)).unwrap().is_none());
    let digest = replacement.proposal.proposal_digest().unwrap();
    replacement.approvals.push(h.approve_transition(digest));
    let (reversed, replaced) = h.post_pair(reversal, replacement.clone()).unwrap();
    assert_eq!(reversed.recorded_at(), replaced.recorded_at());
    let (stored, _) = read_entry(&h.db, replaced.entry_ref().vid)
        .unwrap()
        .unwrap();
    assert_eq!(stored.proposal.class, EntryClass::REPLACEMENT);
    assert_eq!(stored.proposal_digest, digest);
    assert_eq!(stored.approvals, replacement.approvals);
}

#[test]
fn replacement_pair_failure_publishes_neither_member_and_authorizes_before_target_reads() {
    let mut h = harness();
    let target = h
        .post(h.request(
            h.proposal(
                h.rent_legs(100),
                b"pair-refused-original",
                EntryClass::ORIGINAL,
            ),
            &["post"],
        ))
        .unwrap()
        .entry_ref();
    let reversal = h.request(
        h.reversal_of_entry(target, b"pair-refused-reversal"),
        &["post"],
    );
    let replacement = h.request(
        replacement_proposal(
            target,
            h.proposal(
                h.rent_legs(125),
                b"pair-refused-replacement",
                EntryClass::REPLACEMENT,
            ),
        ),
        &["post"],
    );
    let head = h.db.frontier().unwrap();
    let mut no_evidence = replacement.clone();
    no_evidence.proposal.evidence.clear();
    let refusal = h.post_pair(reversal.clone(), no_evidence).unwrap_err();
    assert_eq!(refusal.code, "FA-REF-080", "{refusal}");
    assert_eq!(h.db.frontier().unwrap(), head);
    assert!(h.db.vertex(reversal_vid(target.vid)).unwrap().is_none());
    assert!(
        h.db.vertex(fa_journal::rows::replacement_vid(target.vid))
            .unwrap()
            .is_none()
    );

    let denied = h.request(replacement.proposal.clone(), &[]);
    let existing = h.post_pair(reversal.clone(), denied.clone()).unwrap_err();
    let mut missing_rev = reversal.clone();
    let mut missing_rep = denied;
    let missing = EntryRef {
        vid: VId(0xffff_ffff),
        entry_digest: [0x91; 32],
    };
    missing_rev.proposal.supersession[0].target = missing;
    missing_rep.proposal.supersession[0].target = missing;
    let absent = h.post_pair(missing_rev, missing_rep).unwrap_err();
    assert_eq!(existing, absent);
    assert_eq!(h.db.frontier().unwrap(), head);

    // An already published standalone reversal cannot gain a replacement
    // in a later commit, even with otherwise valid requests.
    h.post(reversal.clone()).unwrap();
    let head = h.db.frontier().unwrap();
    assert_eq!(
        h.post_pair(reversal, replacement).unwrap_err().exit,
        exit::CONFLICT
    );
    assert_eq!(h.db.frontier().unwrap(), head);
}

#[test]
fn legacy_replacement_pair_retry_preserves_the_recorded_identity_without_new_writes() {
    // Immutable history produced by the earlier pair writer used a
    // principal/key-derived Replacement VID. Seed that representation in
    // one native commit; every subsequent action uses the public kernel.
    let mut h = harness_legacy();
    let original = h.proposal(
        h.rent_legs(100),
        b"legacy-pair-original",
        EntryClass::ORIGINAL,
    );
    let target = write_legacy_entry(&mut h, original);
    let reversal = h.request(
        h.reversal_of_entry(target, b"legacy-pair-reversal"),
        &["post"],
    );
    let replacement = h.request(
        replacement_proposal(
            target,
            h.proposal(
                h.rent_legs(125),
                b"legacy-pair-replacement",
                EntryClass::REPLACEMENT,
            ),
        ),
        &["post"],
    );
    let legacy_vid = entry_vid(
        h.book.book_id,
        &replacement.proposal.principal_ref.0.to_le_bytes(),
        &replacement.proposal.idempotency_key,
    );
    let mut entries = fgdb::WriteBatch::new(relation::HAS_LEG);
    let mut supersedes = fgdb::WriteBatch::new(relation::SUPERSEDES);
    let mut in_period = fgdb::WriteBatch::new(relation::IN_PERIOD);
    let mut evidence = fgdb::WriteBatch::new(relation::EVIDENCED_BY);
    let mut posts_to = fgdb::WriteBatch::new(relation::POSTS_TO);
    let mut in_unit = fgdb::WriteBatch::new(relation::IN_UNIT);
    let source = document_vid(&h.evidence[0].document_oid);
    for (vid, request) in [
        (reversal_vid(target.vid), &reversal),
        (legacy_vid, &replacement),
    ] {
        let entry = request
            .proposal
            .clone()
            .seal(request.approvals.clone(), None)
            .unwrap();
        entries.create_vertex(
            vid,
            vec![fa_model::symbols::label::ENTRY],
            fa_model::entry_mirrors(&entry).unwrap(),
        );
        for (i, leg) in entry.proposal.legs.iter().enumerate() {
            let ordinal = u16::try_from(i).unwrap();
            let lvid = leg_vid(vid, ordinal);
            let mut props =
                fa_model::leg_mirrors(leg, ordinal, entry.proposal.effective_date, &h.book.units)
                    .unwrap();
            props.push((
                property::APPLIED,
                fa_journal::rows::mantissa_scalar("applied", 0).unwrap(),
            ));
            entries.create_vertex(lvid, vec![fa_model::symbols::label::LEG], props);
            entries.add_edge(
                edge_id(relation::HAS_LEG, vid, lvid),
                vid,
                lvid,
                vec![(property::ORDINAL, CanonicalScalar::Int(i64::from(ordinal)))],
            );
            posts_to.add_edge(
                edge_id(relation::POSTS_TO, lvid, leg.account_ref),
                lvid,
                leg.account_ref,
                vec![],
            );
            let unit = h.book.units.get(leg.amount.unit).unwrap();
            let uvid =
                fa_model::unit_vid(h.book.book_id, &format!("{}@v{}", unit.code, unit.version));
            in_unit.add_edge(edge_id(relation::IN_UNIT, lvid, uvid), lvid, uvid, vec![]);
        }
        let period = period_vid(&h.book.calendar.id, &h.march);
        in_period.add_edge(
            edge_id(relation::IN_PERIOD, vid, period),
            vid,
            period,
            vec![],
        );
        supersedes.add_edge(
            edge_id(relation::SUPERSEDES, vid, target.vid),
            vid,
            target.vid,
            vec![],
        );
        evidence.add_edge(
            edge_id(relation::EVIDENCED_BY, vid, source),
            vid,
            source,
            vec![],
        );
    }
    let ctx = h.ctx();
    let mut txn = h.db.begin(&ctx.txn()).unwrap();
    txn.write_ordered(
        &mut h.db,
        vec![entries, posts_to, in_unit, in_period, supersedes, evidence],
    )
    .unwrap();
    let recorded_at = h
        .runtime
        .block_on(txn.commit(&mut h.db, &ctx.commit()))
        .unwrap();
    assert!(
        h.db.vertex(fa_journal::rows::replacement_vid(target.vid))
            .unwrap()
            .is_none()
    );
    let (reversed, replaced) = h.post_pair(reversal.clone(), replacement.clone()).unwrap();
    assert!(matches!(reversed, Posted::AlreadyRecorded { .. }));
    assert!(matches!(replaced, Posted::AlreadyRecorded { .. }));
    assert_eq!(replaced.entry_ref().vid, legacy_vid);
    assert_eq!(reversed.recorded_at(), recorded_at);
    assert_eq!(replaced.recorded_at(), recorded_at);
    assert_eq!(h.db.frontier().unwrap(), recorded_at);
    let mut resealed_reversal = reversal.clone();
    let mut resealed_replacement = replacement.clone();
    resealed_reversal.proposal.description = h.statement("March rent", 223);
    resealed_replacement.proposal.description = h.statement("March rent", 224);
    let (resealed_rev, resealed_rep) = h
        .post_pair(resealed_reversal, resealed_replacement)
        .unwrap();
    assert!(matches!(resealed_rev, Posted::AlreadyRecorded { .. }));
    assert!(matches!(resealed_rep, Posted::AlreadyRecorded { .. }));
    assert_eq!(resealed_rev.entry_ref(), reversed.entry_ref());
    assert_eq!(resealed_rep.entry_ref(), replaced.entry_ref());
    assert_eq!(resealed_rev.recorded_at(), recorded_at);
    assert_eq!(resealed_rep.recorded_at(), recorded_at);
    assert_eq!(h.db.frontier().unwrap(), recorded_at);
    let mut altered = replacement.clone();
    altered.proposal.idempotency_key = b"legacy-pair-different-key".to_vec();
    assert_eq!(
        h.post_pair(reversal.clone(), altered).unwrap_err().exit,
        exit::CONFLICT
    );
    assert_eq!(h.db.frontier().unwrap(), recorded_at);
    let mut altered = replacement;
    altered
        .approvals
        .push(h.historical_approval(APPROVER, altered.proposal.proposal_digest().unwrap()));
    let head = h.db.frontier().unwrap();
    assert_eq!(
        h.post_pair(reversal, altered).unwrap_err().exit,
        exit::CONFLICT
    );
    assert_eq!(h.db.frontier().unwrap(), head);
}
