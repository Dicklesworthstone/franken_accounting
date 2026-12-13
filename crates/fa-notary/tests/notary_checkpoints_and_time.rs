//! Notary checkpoint integrity, head-pointer tamper, scratch replay, and
//! time-evidence binding integration tests (split from `tests/notary.rs`).

#[path = "notary/harness.rs"]
mod harness;
#[allow(unused_imports)]
use harness::*;

/// An attacker can write a later version whose own entry digests are
/// perfectly valid. The checkpoint's historical snapshot is unchanged,
/// while head reports would read different accounting facts. Verification
/// and every new proof must detect that disagreement.
#[test]
fn checkpointed_entries_must_remain_unchanged_before_verification_or_production() {
    for change in [
        "resealed payload",
        "retirement",
        "removed label",
        "missing digest",
        "changed digest",
        "malformed payload",
    ] {
        let mut h = harness();
        let target = h.post(h.rent, 125, b"protected-prefix");
        let a = h.checkpoint();
        let saved_proof = prove_inclusion(&h.db, &h.book, &a.state, target, true)
            .unwrap()
            .unwrap();
        let bundle_request = BundleRequest {
            scope: BundleScope::Prefix,
            balances: Vec::new(),
            inline_documents: true,
        };
        let saved_bundle = h.bundle(&a, &bundle_request).unwrap();
        let saved_receipt = h.receipt(&saved_bundle, h.db.frontier().unwrap());
        let saved_bundle_report = fa_verify::verify_bundle(
            &saved_bundle.bytes,
            &[h.signer.public_key()],
            Some(&saved_receipt),
        )
        .unwrap();
        assert!(saved_bundle_report.verified(), "{saved_bundle_report:?}");
        let trusted = outsider_checkpoint(&a);
        let before = Journal::read(
            &h.db,
            &h.book,
            Some(a.state.through_seq),
            a.state.evidence_after,
        )
        .unwrap()
        .unwrap();
        h.post(h.utilities, 75, b"later-prefix");
        let b = h.checkpoint();

        let mut batch = WriteBatch::new(relation::DERIVED_FROM);
        match change {
            "resealed payload" => {
                let row = h.db.vertex(target).unwrap().unwrap();
                let original = fa_model::Entry::decode(
                    &fa_journal::rows::bytes(&row, property::FA_PAYLOAD, "entry.payload").unwrap(),
                )
                .unwrap();
                let mut proposal = original.proposal;
                for leg in &mut proposal.legs {
                    leg.amount.mantissa = leg.amount.mantissa.checked_add(1).unwrap();
                }
                proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
                let rewritten = proposal
                    .seal(original.approvals, original.plan_certificate)
                    .unwrap();
                let payload = rewritten.encode().unwrap();
                assert_eq!(
                    fa_model::Entry::decode(&payload).unwrap(),
                    rewritten,
                    "the attack has valid recalculated digests, not a malformed entry"
                );
                batch.set_vertex_property(
                    target,
                    property::FA_PAYLOAD,
                    Some(CanonicalScalar::bytes(payload).unwrap()),
                );
                batch.set_vertex_property(
                    target,
                    property::FA_DIGEST,
                    Some(CanonicalScalar::bytes(rewritten.entry_digest.to_vec()).unwrap()),
                );
            }
            "retirement" => {
                batch.delete_vertex(target);
            }
            "removed label" => {
                batch.set_vertex_label(target, label::ENTRY, false);
            }
            "missing digest" => {
                batch.set_vertex_property(target, property::FA_DIGEST, None);
            }
            "changed digest" => {
                batch.set_vertex_property(
                    target,
                    property::FA_DIGEST,
                    Some(CanonicalScalar::bytes(vec![0xed; 32]).unwrap()),
                );
            }
            other => {
                assert_eq!(other, "malformed payload", "the cases above are exhaustive");
                batch.set_vertex_property(
                    target,
                    property::FA_PAYLOAD,
                    Some(CanonicalScalar::bytes(b"invalid entry bytes".to_vec()).unwrap()),
                );
            }
        }
        h.write_raw(batch);
        let attacked_head = h.db.frontier().unwrap();

        assert_eq!(
            Journal::read(
                &h.db,
                &h.book,
                Some(a.state.through_seq),
                a.state.evidence_after
            )
            .unwrap()
            .unwrap(),
            before,
            "{change}: the historical view alone cannot expose this attack"
        );
        let verified = verify_accumulator(&h.db, &h.ctx(), &h.book, &h.signer).unwrap();
        assert!(!verified.is_green(), "{change}: {verified:?}");
        assert_eq!(verified.states.len(), 2);
        for state in &verified.states {
            assert!(
                state.finding.as_deref().is_some_and(|finding| {
                    finding.contains(&format!("{:032x}", target.0))
                        && finding.contains(&attacked_head.0.to_string())
                }),
                "{change}: {state:?}"
            );
        }
        for produced in [
            prove_inclusion(&h.db, &h.book, &a.state, target, true),
            prove_inclusion(&h.db, &h.book, &a.state, target, false),
            prove_prefix(&h.db, &h.book, &a.state),
            prove_balance(&h.db, &h.book, &a.state, h.rent, h.usd.0, None),
            prove_consistency(&h.db, &h.book, &a.state.statement(), &b.state),
        ] {
            let refused = produced.unwrap().unwrap_err();
            assert_eq!(refused.code, code::ACCUMULATOR_DRIFT, "{change}");
            assert_eq!(refused.exit, exit::VERIFICATION, "{change}");
            assert!(refused.message.contains(&format!("{:032x}", target.0)));
        }
        let refused = h
            .bundle(&a, &bundle_request)
            .expect_err("a rewritten checkpoint prefix cannot issue a new bundle");
        assert_eq!(refused.code, code::ACCUMULATOR_DRIFT, "{change}");
        assert_eq!(refused.exit, exit::VERIFICATION, "{change}");
        assert!(refused.message.contains(&format!("{:032x}", target.0)));
        let refused = h.checkpoint_refusal();
        assert_eq!(refused.code, code::ACCUMULATOR_DRIFT, "{change}");
        assert_eq!(refused.exit, exit::VERIFICATION, "{change}");
        assert_eq!(
            h.db.frontier().unwrap(),
            attacked_head,
            "{change}: failed verification, proof production and checkpointing never write"
        );
        // Already-produced historical evidence keeps its exact claim. The
        // refusal concerns issuing a new proof from a now-inconsistent book.
        fa_verify::verify_inclusion(&saved_proof, &trusted).unwrap();
        let saved_bundle_report = fa_verify::verify_bundle(
            &saved_bundle.bytes,
            &[h.signer.public_key()],
            Some(&saved_receipt),
        )
        .unwrap();
        assert!(saved_bundle_report.verified(), "{saved_bundle_report:?}");
    }
}

#[test]
fn an_unchanged_checkpoint_prefix_still_proves_after_later_postings() {
    let mut h = harness();
    let target = h.post(h.rent, 300, b"original-prefix");
    let a = h.checkpoint();
    let trusted = outsider_checkpoint(&a);
    let saved = prove_inclusion(&h.db, &h.book, &a.state, target, true)
        .unwrap()
        .unwrap();
    let bundle_request = BundleRequest {
        scope: BundleScope::Prefix,
        balances: Vec::new(),
        inline_documents: true,
    };
    let saved_bundle = h.bundle(&a, &bundle_request).unwrap();
    let prefix = Journal::read(
        &h.db,
        &h.book,
        Some(a.state.through_seq),
        a.state.evidence_after,
    )
    .unwrap()
    .unwrap();

    h.post(h.utilities, 250, b"later-ordinary-posting");
    let b = h.checkpoint();
    let observed_at = h.db.frontier().unwrap();
    prefix
        .verify_unchanged_at(&h.db, observed_at)
        .unwrap()
        .unwrap();
    assert!(
        verify_accumulator(&h.db, &h.ctx(), &h.book, &h.signer)
            .unwrap()
            .is_green()
    );
    let proof = prove_inclusion(&h.db, &h.book, &a.state, target, true)
        .unwrap()
        .unwrap();
    assert_eq!(proof, saved);
    assert_eq!(h.bundle(&a, &bundle_request).unwrap(), saved_bundle);
    fa_verify::verify_inclusion(&proof, &trusted).unwrap();
    let prefix_proof = prove_prefix(&h.db, &h.book, &a.state).unwrap().unwrap();
    fa_verify::verify_prefix(&prefix_proof, &trusted).unwrap();
    let balance = prove_balance(&h.db, &h.book, &a.state, h.rent, h.usd.0, None)
        .unwrap()
        .unwrap();
    let folded = fa_verify::verify_balance(&balance, &trusted).unwrap();
    assert_eq!((folded.claim.debits, folded.claim.credits), (300, 0));
    let extension = prove_consistency(&h.db, &h.book, &a.state.statement(), &b.state)
        .unwrap()
        .unwrap();
    let extended = outsider_checkpoint(&b);
    assert_eq!(
        fa_verify::verify_consistency(&extension, &trusted, &extended)
            .unwrap()
            .extended,
        extended
    );
    assert_eq!(h.db.frontier().unwrap(), observed_at);
}

/// Tampering that breaks the chain itself — a state's bytes rewritten in
/// place, a head pointer naming nothing — is a verification finding (and a
/// checkpoint refusal with exit 8), never a read error.
#[test]
fn a_rewritten_state_or_dangling_head_is_a_finding_and_blocks_checkpoints() {
    let mut h = harness();
    h.post(h.rent, 5, b"w1");
    let a = h.checkpoint();
    h.post(h.rent, 6, b"w2");
    let b = h.checkpoint();

    // Rewrite a's payload in place: b still loads, but its predecessor is no
    // longer the object b's prev_state_oid names.
    let mut rewritten = a.state.clone();
    rewritten.leaf_count += 1;
    let mut batch = WriteBatch::new(relation::DERIVED_FROM);
    batch.set_vertex_property(
        a.vid,
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(rewritten.canonical_bytes().unwrap()).unwrap()),
    );
    h.write_raw(batch);
    let found =
        verify_accumulator(&h.db, &h.ctx(), &h.book, &h.signer).expect("a finding, not an error");
    assert!(!found.is_green());
    assert!(
        found
            .broken
            .as_deref()
            .is_some_and(|why| why.contains("does not hash to its oid")),
        "{found:?}"
    );
    assert_eq!(found.states.len(), 1);
    assert_eq!(found.states[0].oid, b.oid);
    assert!(found.states[0].finding.is_none());
    assert!(
        chain(&h.db, None).is_err(),
        "the strict listing refuses a broken chain"
    );

    // Point the head at nothing.
    let mut batch = WriteBatch::new(relation::DERIVED_FROM);
    batch.set_vertex_property(
        book_root(),
        property::ACCUMULATOR_HEAD,
        Some(CanonicalScalar::bytes(vec![0xee; 32]).unwrap()),
    );
    h.write_raw(batch);
    let found = verify_accumulator(&h.db, &h.ctx(), &h.book, &h.signer).unwrap();
    assert!(
        found
            .broken
            .as_deref()
            .is_some_and(|why| why.contains("named but absent")),
        "{found:?}"
    );
    assert!(found.states.is_empty());
    let mut unchained = found.unchained.clone();
    unchained.sort_by_key(|v| v.0);
    let mut expected = vec![a.vid, b.vid, checkpoint_vid(&a.oid), checkpoint_vid(&b.oid)];
    expected.sort_by_key(|v| v.0);
    assert_eq!(
        unchained, expected,
        "both real states and their checkpoints are now unreachable"
    );
    let refused = h.checkpoint_refusal();
    assert_eq!(refused.code, code::ACCUMULATOR_DRIFT);
    assert_eq!(refused.exit, exit::VERIFICATION);
}

#[test]
fn checkpoint_refuses_to_fork_a_cleared_or_rewound_head() {
    for clear_head in [false, true] {
        let mut h = harness();
        let ctx = h.ctx();
        let mut memo = fa_notary::CarriedAccumulator::default();
        let (first, _) = h
            .runtime
            .block_on(fa_notary::checkpoint_carried_counted(
                &mut h.db, &ctx, &h.book, &h.signer, &mut memo,
            ))
            .unwrap();
        let first = first.unwrap().stored;
        h.post(h.rent, 5, b"after-first");
        let second = h.checkpoint();

        // The retained memo still matches the first genuine publication.
        // Rewinding the pointer must not turn it into the parent of a fork.
        let mut change = WriteBatch::new(relation::DERIVED_FROM);
        change.set_vertex_property(
            book_root(),
            property::ACCUMULATOR_HEAD,
            (!clear_head).then(|| CanonicalScalar::bytes(first.oid.0.to_vec()).unwrap()),
        );
        h.write_raw(change);
        let frontier = h.db.frontier().unwrap();
        let found = verify_accumulator(&h.db, &ctx, &h.book, &h.signer).unwrap();
        assert!(found.unchained.contains(&second.vid));
        let (outcome, _) = h
            .runtime
            .block_on(fa_notary::checkpoint_carried_counted(
                &mut h.db, &ctx, &h.book, &h.signer, &mut memo,
            ))
            .unwrap();
        for refused in [outcome.unwrap_err(), h.checkpoint_refusal()] {
            assert_eq!(refused.code, code::ACCUMULATOR_DRIFT);
            assert_eq!(refused.exit, exit::VERIFICATION);
        }
        assert_eq!(h.db.frontier().unwrap(), frontier);
    }
}

/// The timing half of the same review: a predecessor claiming the prefix
/// through the very commit that records it has the right counts (that
/// commit adds no entry) and is still refused, by its sequence.
#[test]
fn checkpoint_refuses_a_predecessor_that_claims_its_own_recording_commit() {
    let mut h = harness();
    h.post(h.rent, 1, b"g1");
    let a = h.checkpoint();
    let next = CommitSeq(h.db.frontier().unwrap().0 + 1);
    let journal = Journal::read_with_boundaries(
        &h.db,
        &h.book,
        None,
        a.state.evidence_after,
        a.state.access_after,
    )
    .unwrap()
    .unwrap();
    let mut early = AccumulatorState::of_journal(&journal, Some(a.oid));
    early.through_seq = next;
    let (_, recorded_at) = h.plant_state(&early, Some(a.oid));
    assert_eq!(
        recorded_at, next,
        "the plant commits at the claimed sequence"
    );
    h.post(h.rent, 2, b"g2");

    let found = verify_accumulator(&h.db, &h.ctx(), &h.book, &h.signer).unwrap();
    assert!(
        found.states[0]
            .finding
            .as_deref()
            .is_some_and(|f| f.contains("claims a prefix through")),
        "{found:?}"
    );
    let refused = h.checkpoint_refusal();
    assert_eq!(refused.code, code::ACCUMULATOR_DRIFT);
    assert!(
        refused.message.contains("claims a prefix through"),
        "{refused:?}"
    );
}

/// fa-kjl acceptance example: a scratch replay with intervening system
/// records (plan §15.2). The notary's checkpoints are maintenance: the
/// `AccumulatorState` vertex, the signed `TransparencyCheckpoint` beside it
/// (it signs the source's prefix by sequence numbers a scratch book does
/// not share), and the head pointer their commit moves on the book root. A
/// book whose posts are interleaved with two checkpoints replays into a
/// scratch book that holds every entry, no checkpoint and no head pointer;
/// neither checkpoint commit is paired, the map verifies, and the scratch
/// book's March fold is the source's.
#[test]
fn a_scratch_replay_carries_no_notary_checkpoint_and_verifies() {
    let mut h = harness();
    h.post(h.rent, 1_000, b"r1");
    let first = h.checkpoint();
    h.post(h.utilities, 250, b"u1");
    let second = h.checkpoint();
    h.post(h.rent, 500, b"r2");
    let head = h.db.frontier().unwrap();
    // Positive controls: the source holds both checkpoints and its head
    // pointer, so the scratch negatives below cannot pass vacuously.
    for checkpoint_label in [label::ACCUMULATOR_STATE, label::TRANSPARENCY_CHECKPOINT] {
        assert_eq!(
            h.db.vertices_at(head)
                .unwrap()
                .iter()
                .filter(|v| v.labels.contains(&checkpoint_label))
                .count(),
            2,
            "the source holds both checkpoints"
        );
    }
    assert!(
        fa_journal::rows::prop(
            &h.db.vertex(book_root()).unwrap().expect("root"),
            property::ACCUMULATOR_HEAD
        )
        .is_some(),
        "the source's root points at its latest checkpoint"
    );
    let ctx = h.ctx();
    let keys = DatabaseKeys::new(
        [0x7a; 32],
        DatabaseSecurityNamespaceId([0x7b; 32]),
        [0x7c; 32],
    );
    let mut scratch = h
        .runtime
        .block_on(async { Database::open_memory(&ctx.commit(), keys).await })
        .expect("a fresh scratch database");
    let (db, book, runtime) = (&mut h.db, &h.book, &h.runtime);
    let map = runtime
        .block_on(async { replay_into(db, &mut scratch, &ctx, book, Some(head)).await })
        .expect("kernel")
        .expect("replays");
    for checkpoint in [first.recorded_at, second.recorded_at] {
        assert!(
            map.pairs.iter().all(|p| p.source_seq != checkpoint),
            "a checkpoint commit is never paired"
        );
    }
    let verified = fa_registers::replay::verify_replay(&h.db, &scratch, &h.book, &map)
        .expect("kernel")
        .expect("the map verifies");
    assert_eq!(verified.pairs_checked, map.pairs.len());
    let at = scratch.frontier().unwrap();
    assert!(
        scratch
            .vertices_at(at)
            .unwrap()
            .iter()
            .all(|v| !v.labels.contains(&label::ACCUMULATOR_STATE)
                && !v.labels.contains(&label::TRANSPARENCY_CHECKPOINT)),
        "no checkpoint, signed or not, reaches the scratch book"
    );
    assert!(
        fa_journal::rows::prop(
            &scratch.vertex(book_root()).unwrap().expect("root"),
            property::ACCUMULATOR_HEAD
        )
        .is_none(),
        "nor a head pointer to one"
    );
    let fold = |db: &Database<MemVfs>| {
        fa_registers::fold_period(db, &h.book, "FY2026-P03")
            .expect("fold")
            .cells
    };
    assert!(!fold(&h.db).is_empty(), "the source's March fold has cells");
    assert_eq!(fold(&scratch), fold(&h.db));
}

#[test]
fn checkpoint_binds_its_prefix_tick_and_preserves_uncorroborated_observations() {
    let mut h = harness();
    let first_tick = h.tick(1_000, true);
    let first = h.checkpointed();
    assert!(first_tick.recorded_at <= first.stored.state.through_seq);
    assert!(first.stored.state.through_seq < first.stored.recorded_at);
    assert_eq!(
        signed_checkpoint(&h, &first).time_evidence_oid,
        Some(first_tick.entry_ref.entry_digest)
    );

    let uncorroborated = h.tick(1_100, false);
    let old = fa_notary::stored_checkpoint(&h.db, &h.ctx(), &h.book, &first.stored, &h.signer)
        .unwrap()
        .unwrap();
    assert_eq!(
        old.bytes, first.checkpoint.bytes,
        "later ticks cannot change a signed prefix"
    );

    let second = h.checkpointed();
    assert_eq!(
        signed_checkpoint(&h, &second).time_evidence_oid,
        Some(uncorroborated.entry_ref.entry_digest),
        "the latest observation must not be replaced by an older corroborated tick"
    );
    let journal = Journal::read(
        &h.db,
        &h.book,
        Some(second.stored.state.through_seq),
        second.stored.state.evidence_after,
    )
    .unwrap()
    .unwrap();
    let leaf = journal
        .leaves
        .iter()
        .find(|leaf| leaf.vid == uncorroborated.entry_ref.vid)
        .expect("the signed time reference has its complete retained payload");
    let fa_notary::journal::Record::Entry(entry) = leaf.record().unwrap() else {
        panic!("TimeEvidence is an Entry");
    };
    assert!(matches!(
        entry.proposal.control,
        Some(fa_model::ControlPayload::TimeTick {
            observed_utc_ns: 1_100,
            monotonic_ok: false,
            ..
        })
    ));
    h.tick(1_200, true);
    assert!(
        verify_accumulator(&h.db, &h.ctx(), &h.book, &h.signer)
            .unwrap()
            .is_green()
    );
}

/// Canonical hashes do not make a mismatched class/payload or an unsupported
/// time source an admitted TimeEvidence record. Check the entire prefix, even
/// when a newer, well-formed tick would otherwise supply its time reference.
#[test]
fn checkpoint_time_binding_rejects_malformed_candidates_anywhere_in_its_prefix() {
    for change in [
        "class",
        "payload",
        "source",
        "origin",
        "origin-digest",
        "identity",
    ] {
        for older in [true, false] {
            let mut h = harness();
            let first = h.tick(1_000, true);
            let second = h.tick(1_100, true);
            let target = if older { first } else { second }.entry_ref.vid;
            let row = h.db.vertex(target).unwrap().unwrap();
            let original = fa_model::Entry::decode(
                &fa_journal::rows::bytes(&row, property::FA_PAYLOAD, "tick.payload").unwrap(),
            )
            .unwrap();
            let mut proposal = original.proposal;
            match change {
                "class" => proposal.class = EntryClass::SCHEMA_CONTROL,
                "payload" => {
                    proposal.control = Some(fa_model::ControlPayload::SchemaChange {
                        kind: 0,
                        canonical_bytes: Vec::new(),
                    });
                }
                "source" => {
                    let Some(fa_model::ControlPayload::TimeTick { source, .. }) =
                        proposal.control.as_mut()
                    else {
                        panic!("the fixture is a tick");
                    };
                    *source = 1;
                }
                "origin" => {
                    proposal.origin = EntryOrigin::Intent {
                        intent_oid: Oid([0x73; 32]),
                        intent_kind: 1,
                    };
                }
                "origin-digest" => {
                    let EntryOrigin::Control {
                        spec_body_digest, ..
                    } = &mut proposal.origin
                    else {
                        panic!("the fixture is a control");
                    };
                    spec_body_digest[0] ^= 1;
                }
                _ => proposal.idempotency_key.push(0x74),
            }
            let rewritten = proposal
                .seal(original.approvals, original.plan_certificate)
                .unwrap();
            let payload = rewritten.encode().unwrap();
            assert_eq!(
                fa_model::Entry::decode(&payload).unwrap(),
                rewritten,
                "{change}: the attack has valid canonical encoding and recomputed digests"
            );
            let mut batch = WriteBatch::new(relation::DERIVED_FROM);
            batch.set_vertex_property(
                target,
                property::FA_PAYLOAD,
                Some(CanonicalScalar::bytes(payload).unwrap()),
            );
            batch.set_vertex_property(
                target,
                property::FA_DIGEST,
                Some(CanonicalScalar::bytes(rewritten.entry_digest.to_vec()).unwrap()),
            );
            h.write_raw(batch);
            let before = h.db.frontier().unwrap();
            let ctx = h.ctx();
            let result = h
                .runtime
                .block_on(checkpoint(&mut h.db, &ctx, &h.book, &h.signer));
            assert!(
                matches!(result, Err(fa_journal::KernelError::Corrupt(ref why)) if why.contains("TimeEvidence")),
                "{change}, older={older}: {result:?}"
            );
            assert_eq!(h.db.frontier().unwrap(), before, "nothing may be published");
            assert!(latest(&h.db, None).unwrap().is_none());
        }
    }
}

/// Deliberately re-sign a changed binding with the *trusted* key. Signature
/// validation alone admits these bytes; prefix recomputation must reject them.
fn rewrite_checkpoint_time_binding(
    h: &mut Harness,
    checkpoint: &fa_notary::Checkpointed,
    binding: Option<Oid>,
) -> Vec<u8> {
    let mut body = checkpoint.checkpoint.checkpoint.body.clone();
    body.time_evidence_oid = binding;
    let signed = fa_notary::TransparencyCheckpoint::sign(body, &[&h.signer]).unwrap();
    let payload = signed.canonical_bytes().unwrap();
    let oid = fa_notary::checkpoint::checkpoint_oid(&payload);
    let mut batch = WriteBatch::new(relation::CHECKPOINTS);
    batch.set_vertex_property(
        checkpoint.checkpoint.vid,
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(payload.clone()).unwrap()),
    );
    batch.set_vertex_property(
        checkpoint.checkpoint.vid,
        property::FA_DIGEST,
        Some(CanonicalScalar::bytes(oid.0.to_vec()).unwrap()),
    );
    h.write_raw(batch);
    payload
}

#[test]
fn checkpoint_time_binding_rejects_future_foreign_stale_and_non_tick_records() {
    for variant in ["future", "foreign", "stale", "non-tick", "changed-digest"] {
        let mut h = harness();
        let older = h.tick(1_000, true);
        let latest = h.tick(1_100, true);
        let non_tick = h.post(h.rent, 17, b"not-a-tick");
        let through = h.db.frontier().unwrap();
        let future = h.tick(1_200, true);
        let binding = match variant {
            "future" => Oid(future.entry_ref.entry_digest),
            "stale" => Oid(older.entry_ref.entry_digest),
            "non-tick" => {
                let row = h.db.vertex(non_tick).unwrap().unwrap();
                let payload = fa_journal::rows::bytes(&row, property::FA_PAYLOAD, "entry").unwrap();
                Oid(fa_model::Entry::decode(&payload).unwrap().entry_digest)
            }
            "foreign" => {
                let row = h.db.vertex(latest.entry_ref.vid).unwrap().unwrap();
                let payload = fa_journal::rows::bytes(&row, property::FA_PAYLOAD, "tick").unwrap();
                let mut proposal = fa_model::Entry::decode(&payload).unwrap().proposal;
                proposal.book_id = Id128([0x95; 16]);
                Oid(proposal.seal(Vec::new(), None).unwrap().entry_digest)
            }
            _ => {
                let mut digest = latest.entry_ref.entry_digest;
                digest[0] ^= 1;
                Oid(digest)
            }
        };
        let checkpoint = h.plant_first_checkpoint(through, Some(binding));
        fa_verify::verify_checkpoint(&checkpoint.checkpoint.bytes, &[h.signer.public_key()])
            .expect("the valid signature alone does not prove the time reference");
        let checked = verify_accumulator(&h.db, &h.ctx(), &h.book, &h.signer).unwrap();
        assert!(!checked.is_green(), "{variant}: {checked:?}");
        let refusal =
            fa_notary::stored_checkpoint(&h.db, &h.ctx(), &h.book, &checkpoint.stored, &h.signer)
                .unwrap()
                .expect_err(variant);
        assert_eq!(refusal.code, code::CHECKPOINT_INVALID, "{variant}");
        assert_eq!(refusal.exit, exit::VERIFICATION, "{variant}");
        assert_eq!(
            h.checkpoint_refusal().code,
            code::CHECKPOINT_INVALID,
            "{variant}"
        );
    }
}

#[test]
fn legacy_unbound_checkpoint_remains_valid_when_later_checkpoints_bind_time() {
    let mut h = harness();
    h.tick(1_000, true);
    // Construct the exact optional-field form produced before fa-7uhr,
    // including in books that already had TimeEvidence observations.
    let legacy = h.plant_first_checkpoint(h.db.frontier().unwrap(), None);
    let legacy_bytes = legacy.checkpoint.bytes.clone();
    let retained =
        fa_notary::stored_checkpoint(&h.db, &h.ctx(), &h.book, &legacy.stored, &h.signer)
            .unwrap()
            .unwrap();
    assert_eq!(retained.bytes, legacy_bytes);
    assert_eq!(
        fa_verify::verify_checkpoint(&legacy_bytes, &[h.signer.public_key()])
            .unwrap()
            .time_evidence_oid,
        None
    );
    assert_eq!(retained.checkpoint.body.time_evidence_oid, None);
    let tick = h.tick(1_100, true);
    let next = h.checkpointed();
    assert_eq!(next.stored.state.prev_state_oid, Some(legacy.stored.oid));
    assert_eq!(
        signed_checkpoint(&h, &next).time_evidence_oid,
        Some(tick.entry_ref.entry_digest)
    );
    assert!(
        verify_accumulator(&h.db, &h.ctx(), &h.book, &h.signer)
            .unwrap()
            .is_green()
    );
}

#[test]
fn checkpoint_time_binding_cannot_be_removed_by_resigning() {
    let mut h = harness();
    let tick = h.tick(1_000, true);
    let original = h.checkpointed();
    assert_eq!(
        signed_checkpoint(&h, &original).time_evidence_oid,
        Some(tick.entry_ref.entry_digest)
    );
    let stripped = rewrite_checkpoint_time_binding(&mut h, &original, None);
    fa_verify::verify_checkpoint(&stripped, &[h.signer.public_key()])
        .expect("the trusted signer re-signed the downgraded body");
    let checked = verify_accumulator(&h.db, &h.ctx(), &h.book, &h.signer).unwrap();
    assert!(!checked.is_green());
    assert!(
        checked.states[0]
            .finding
            .as_deref()
            .is_some_and(|finding| finding.contains("originally published")),
        "{checked:?}"
    );
    let refused =
        fa_notary::stored_checkpoint(&h.db, &h.ctx(), &h.book, &original.stored, &h.signer)
            .unwrap()
            .unwrap_err();
    assert_eq!(refused.code, code::CHECKPOINT_INVALID);
    assert_eq!(refused.exit, exit::VERIFICATION);
    assert_eq!(h.checkpoint_refusal().code, code::CHECKPOINT_INVALID);
}
