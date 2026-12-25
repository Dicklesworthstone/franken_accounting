//! Notary evidence-record leaves, shared accumulator chain observation,
//! carried checkpoints, and access-event coverage tests
//! (split from `tests/notary.rs`).

#[path = "notary/harness.rs"]
mod harness;
#[allow(unused_imports)]
use harness::*;

const REVIEWER: VId = VId(11);
const CUSTODIAN: VId = VId(12);

/// What a fa-va02 scenario recorded: every evidence vertex, by kind.
struct Evidence {
    entry: VId,
    receipts: [VId; 2],
    review: VId,
    supplement: VId,
    transfer: VId,
}

/// An entry, then a second document (its import receipt), a Reviewed
/// attestation of the fixture document, a supplement attaching the second
/// document to the entry, and a custody transfer of the fixture document —
/// one commit each, after the fixture's own import receipt.
fn record_evidence(h: &mut Harness) -> Evidence {
    let entry = h.post(h.rent, 500, b"evidenced");
    let fixture = h.evidence[0].document_oid;
    let second = Document {
        book_id: h.book.book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: b"RECEIPT (the supplement's document)".to_vec(),
    };
    let ctx = h.ctx();
    let entry_digest =
        h.db.vertex(entry)
            .unwrap()
            .map(|row| fa_journal::rows::bytes(&row, property::FA_DIGEST, "digest").unwrap())
            .unwrap();
    let supplement = fa_journal::evidence::SupplementalEvidence {
        book_id: h.book.book_id,
        entry_ref: fa_model::EntryRef {
            vid: entry,
            entry_digest: entry_digest.try_into().unwrap(),
        },
        documents: vec![second.evidence_ref(1)],
        attached_by: PRINCIPAL,
    };
    let receipts = [
        fa_journal::custody::custody_vid(h.book.book_id, &fixture, 0),
        fa_journal::custody::custody_vid(h.book.book_id, &second.oid(), 0),
    ];
    let db = &mut h.db;
    let book = &h.book;
    let (review, attached, moved) = h.runtime.block_on(async move {
        add_document(db, &ctx, book, &second)
            .await
            .expect("kernel")
            .expect("the second document is admitted");
        let review = record_review(
            db,
            &ctx,
            book,
            &Capability::embedded(REVIEWER, &["approve"]).unwrap(),
            None,
            REVIEWER,
            fixture,
            Vec::new(),
        )
        .await
        .expect("kernel")
        .expect("the review is admitted");
        let attached = fa_journal::evidence::attach_evidence(
            db,
            &ctx,
            book,
            &Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
            &supplement,
        )
        .await
        .expect("kernel")
        .expect("the supplement is admitted");
        let moved = transfer_custody(
            db,
            &ctx,
            book,
            &Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
            fixture,
            PRINCIPAL,
            CUSTODIAN,
        )
        .await
        .expect("kernel")
        .expect("the transfer is admitted");
        (review, attached, moved)
    });
    Evidence {
        entry,
        receipts,
        review: review.vid,
        supplement: attached.vid,
        transfer: moved.event,
    }
}

/// The same record of the same kind with one identity changed and every
/// digest recomputed: what a key holder rewriting history would store.
fn rewritten(record: fa_notary::Record) -> fa_notary::Record {
    use fa_journal::custody::CustodyBody;
    let bump = |v: &mut VId| *v = VId(v.0 + 1);
    match record {
        fa_notary::Record::Attestation(mut a) => {
            bump(&mut a.attestation.principal);
            a.signed_digest = a.attestation.signed_digest().unwrap();
            fa_notary::Record::Attestation(a)
        }
        fa_notary::Record::Custody(mut e) => {
            match &mut e.body {
                CustodyBody::Receipt { received_by, .. } => bump(received_by),
                CustodyBody::Transfer { to, .. } => bump(to),
            }
            fa_notary::Record::Custody(e)
        }
        fa_notary::Record::Supplement(mut s) => {
            bump(&mut s.attached_by);
            fa_notary::Record::Supplement(s)
        }
        fa_notary::Record::Access(mut event) => {
            bump(&mut event.record.principal);
            fa_notary::Record::Access(event)
        }
        entry @ fa_notary::Record::Entry(_) => entry,
    }
}

/// fa-va02: attestations, import receipts, custody transfers and
/// supplemental evidence are leaves in commit order beside the entries;
/// each proves inclusion with its record to the independent verifier, the
/// payload-complete prefix authenticates all of them, and the whole-prefix
/// bundle still carries exactly the entries.
#[test]
fn evidence_records_are_leaves_the_independent_verifier_recomputes() {
    let mut h = harness();
    let ev = record_evidence(&mut h);
    let a = h.checkpoint();
    let trusted = outsider_checkpoint(&a);
    let journal = Journal::read(
        &h.db,
        &h.book,
        Some(a.state.through_seq),
        a.state.evidence_after,
    )
    .unwrap()
    .unwrap();
    use fa_notary::journal::{
        KIND_ATTESTATION, KIND_CUSTODY_TRANSFER, KIND_ENTRY, KIND_IMPORT_RECEIPT,
        KIND_SUPPLEMENTAL_EVIDENCE,
    };
    let leaves: Vec<(VId, u8)> = journal
        .leaves
        .iter()
        .map(|l| (l.vid, l.envelope.kind))
        .collect();
    assert_eq!(
        leaves[3..],
        [
            (ev.receipts[0], KIND_IMPORT_RECEIPT),
            (ev.entry, KIND_ENTRY),
            (ev.receipts[1], KIND_IMPORT_RECEIPT),
            (ev.review, KIND_ATTESTATION),
            (ev.supplement, KIND_SUPPLEMENTAL_EVIDENCE),
            (ev.transfer, KIND_CUSTODY_TRANSFER),
        ]
    );
    assert_eq!(trusted.leaf_count, 9);
    for leaf in &journal.leaves {
        let proof = prove_inclusion(&h.db, &h.book, &a.state, leaf.vid, true)
            .unwrap()
            .unwrap();
        let report = fa_verify::verify_inclusion(&proof, &trusted).expect("inclusion verifies");
        assert_eq!(report.record, RecordCheck::Recomputed);
        assert_eq!(report.envelope.kind, leaf.envelope.kind);
        assert_eq!(report.envelope.encode(), leaf.envelope_bytes);
    }
    let complete = fa_notary::prefix::prove_prefix_with_records(&h.db, &h.book, &a.state)
        .unwrap()
        .unwrap();
    let verified =
        fa_verify::proof::production::derivation::verify_prefix_with_records(&complete, &trusted)
            .expect("every record of the complete prefix verifies");
    assert_eq!(verified.envelopes.len(), journal.leaves.len());
    assert!(
        verify_accumulator(&h.db, &h.ctx(), &h.book, &h.signer)
            .unwrap()
            .is_green()
    );

    // A whole-prefix bundle discloses the entries, not the evidence records.
    let request = BundleRequest {
        scope: BundleScope::Prefix,
        balances: Vec::new(),
        inline_documents: false,
    };
    let bundle = h.bundle(&a, &request).unwrap();
    let receipt = h.receipt(&bundle, h.db.frontier().unwrap());
    let report = fa_verify::verify_bundle(&bundle.bytes, &[h.signer.public_key()], Some(&receipt))
        .expect("readable bundle");
    assert!(report.verified(), "{:#?}", not_passed(&report));
    let named = BundleRequest {
        scope: BundleScope::Entries(vec![ev.review]),
        balances: Vec::new(),
        inline_documents: false,
    };
    let refused = h.bundle(&a, &named).unwrap_err();
    assert_eq!(refused.code, code::NOT_IN_PREFIX);
}

/// fa-va02 acceptance: rewriting an attestation, a receipt, a transfer or a
/// supplement under the book's keys — valid digests and all — is found by
/// recomputation (exit 8), blocks every new checkpoint and proof, and fails
/// the outsider's inclusion check of the rewritten record, while the
/// outsider's proof saved before the rewrite still verifies.
#[test]
fn a_rewrite_of_any_evidence_record_is_found() {
    for which in ["receipt", "review", "supplement", "transfer"] {
        let mut h = harness();
        let ev = record_evidence(&mut h);
        let a = h.checkpoint();
        let trusted = outsider_checkpoint(&a);
        let target = match which {
            "receipt" => ev.receipts[0],
            "review" => ev.review,
            "supplement" => ev.supplement,
            _ => ev.transfer,
        };
        let saved = prove_inclusion(&h.db, &h.book, &a.state, target, true)
            .unwrap()
            .unwrap();
        let before = Journal::read(
            &h.db,
            &h.book,
            Some(a.state.through_seq),
            a.state.evidence_after,
        )
        .unwrap()
        .unwrap();

        let row = h.db.vertex(target).unwrap().unwrap();
        let original = fa_notary::Record::of_row(&row).unwrap().unwrap();
        let honest = original.payload().unwrap();
        let forged = rewritten(original);
        let payload = forged.payload().unwrap();
        assert_ne!(payload, honest, "{which}");
        assert_eq!(payload.len(), honest.len(), "{which}");
        let mut batch = WriteBatch::new(relation::DERIVED_FROM);
        batch.set_vertex_property(
            target,
            property::FA_PAYLOAD,
            Some(CanonicalScalar::bytes(payload.clone()).unwrap()),
        );
        batch.set_vertex_property(
            target,
            property::FA_DIGEST,
            Some(CanonicalScalar::bytes(forged.record_digest().unwrap().to_vec()).unwrap()),
        );
        h.write_raw(batch);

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
            "{which}: the historical view alone cannot expose this rewrite"
        );
        let found = verify_accumulator(&h.db, &h.ctx(), &h.book, &h.signer).unwrap();
        assert!(!found.is_green(), "{which}");
        assert!(
            found.states[0].finding.as_deref().is_some_and(|f| f
                .contains(&format!("{:032x}", target.0))
                && f.contains("evidence record")),
            "{which}: {found:?}"
        );
        let refused = h.checkpoint_refusal();
        assert_eq!(refused.code, code::ACCUMULATOR_DRIFT, "{which}");
        assert_eq!(refused.exit, exit::VERIFICATION, "{which}");
        let no_proof = prove_inclusion(&h.db, &h.book, &a.state, target, true)
            .unwrap()
            .unwrap_err();
        assert_eq!(no_proof.code, code::ACCUMULATOR_DRIFT, "{which}");

        // The outsider: the saved proof still verifies; the same proof
        // carrying the rewritten record does not.
        fa_verify::verify_inclusion(&saved, &trusted).expect("the saved proof verifies");
        let at = saved
            .windows(honest.len())
            .position(|w| w == honest.as_slice())
            .unwrap();
        let mut spliced = saved.clone();
        spliced[at..at + payload.len()].copy_from_slice(&payload);
        assert!(
            matches!(
                fa_verify::verify_inclusion(&spliced, &trusted),
                Err(VerifyError::Record(_))
            ),
            "{which}"
        );
    }
}

/// A state that moves its evidence boundary — here to hide the attestation
/// recorded before it — is found, even though the journal reproduces its
/// root under the boundary it claims.
#[test]
fn a_state_that_moves_its_evidence_boundary_is_found() {
    let mut h = harness();
    let ev = record_evidence(&mut h);
    let a = h
        .plant_first_checkpoint(h.db.frontier().unwrap(), None)
        .stored;
    let b = h.checkpoint();
    assert_eq!(b.state.evidence_after, a.state.evidence_after);
    assert_eq!(b.state.access_after, Some(a.state.through_seq));
    // Move only evidence coverage: the upgraded access boundary stays
    // correct, so the independent evidence chain rule must catch this.
    let hidden = Journal::read_with_boundaries(
        &h.db,
        &h.book,
        None,
        Some(a.state.through_seq),
        b.state.access_after,
    )
    .unwrap()
    .unwrap();
    assert!(hidden.leaf_index(ev.review).is_none());
    let forged = AccumulatorState::of_journal(&hidden, Some(b.oid));
    assert_eq!(forged.evidence_after, Some(a.state.through_seq));
    assert_eq!(forged.access_after, b.state.access_after);
    let bytes = forged.canonical_bytes().unwrap();
    let oid = state_oid(&bytes);
    let mut batch = WriteBatch::new(relation::DERIVED_FROM);
    batch.create_vertex(
        state_vid(&oid),
        vec![label::ACCUMULATOR_STATE],
        vec![
            (property::FA_PAYLOAD, CanonicalScalar::bytes(bytes).unwrap()),
            (
                property::FA_DIGEST,
                CanonicalScalar::bytes(oid.0.to_vec()).unwrap(),
            ),
        ],
    );
    batch.compare_and_set_vertex_property(
        book_root(),
        property::ACCUMULATOR_HEAD,
        Some(CanonicalScalar::bytes(b.oid.0.to_vec()).unwrap()),
        CanonicalScalar::bytes(oid.0.to_vec()).unwrap(),
        WriteMismatchPolicy::AbortWrite,
    );
    h.write_raw(batch);
    let found = verify_accumulator(&h.db, &h.ctx(), &h.book, &h.signer).unwrap();
    assert!(
        found.states[0]
            .finding
            .as_deref()
            .is_some_and(|f| f.contains("evidence boundary")),
        "{found:?}"
    );
    assert!(found.states[1..].iter().all(|s| s.finding.is_none()));
}

/// Literal snapshot oracle for chains whose state framing, coverage and
/// signed checkpoints are valid. It deliberately selects every prefix anew,
/// including records absent from the latest snapshot, and checks its current
/// immutable bytes in the original journal order.
fn literal_chain_records(h: &Harness) -> Vec<fa_notary::StateCheck> {
    let at = h.db.frontier().unwrap();
    chain(&h.db, None)
        .unwrap()
        .into_iter()
        .map(|stored| {
            let state = &stored.state;
            let journal = Journal::read_with_boundaries(
                &h.db,
                &h.book,
                Some(state.through_seq),
                state.evidence_after,
                state.access_after,
            )
            .unwrap()
            .unwrap();
            let recomputed = AccumulatorState::of_journal(&journal, state.prev_state_oid);
            assert_eq!(recomputed, *state, "fixture state is its historical prefix");
            let finding = journal
                .verify_unchanged_at(&h.db, at)
                .unwrap()
                .err()
                .map(|refusal| refusal.message);
            if finding.is_none() {
                fa_notary::stored_checkpoint(&h.db, &h.ctx(), &h.book, &stored, &h.signer)
                    .unwrap()
                    .expect("fixture checkpoint independently recomputes");
            }
            fa_notary::StateCheck {
                oid: stored.oid,
                through_seq: state.through_seq,
                leaf_count: state.leaf_count,
                recorded_at: stored.recorded_at,
                evidence_after: state.evidence_after,
                access_after: state.access_after,
                leaf_kinds: Some(journal.leaf_kinds()),
                finding,
            }
        })
        .collect()
}

#[test]
fn accumulator_chain_shares_one_native_population_and_preserves_every_prefix() {
    let mut h = harness();
    let mut checkpoints = Vec::new();
    for i in 0..12u8 {
        let account = if i.is_multiple_of(2) {
            h.rent
        } else {
            h.utilities
        };
        h.post_on(
            account,
            i128::from(i) + 100,
            &[b's', i],
            28 - i,
            if i.is_multiple_of(3) {
                EntryClass::PENDING
            } else {
                EntryClass::ORIGINAL
            },
        );
        if i.is_multiple_of(4) {
            h.tick(10_000 + u64::from(i), true);
        }
        checkpoints.push(h.checkpoint());
    }
    // A late-effective posting beyond the latest checkpoint must not leak
    // into any older population or change its count/root/TimeEvidence.
    h.post_on(h.rent, 1, b"not-checkpointed", 1, EntryClass::ORIGINAL);
    let expected = literal_chain_records(&h);
    let (verified, work) =
        fa_notary::verify_accumulator_counted(&h.db, &h.ctx(), &h.book, &h.signer).unwrap();
    assert!(verified.is_green(), "{verified:?}");
    assert_eq!(verified.states, expected);
    assert_eq!(work.shared_prefixes, checkpoints.len(), "{work:?}");
    assert_eq!(work.literal_prefixes, 0, "{work:?}");
    assert_eq!(work.journal_full_reads, 1, "{work:?}");
    let newest = checkpoints.last().unwrap();
    assert_eq!(work.journal_records_decoded as u64, newest.state.leaf_count);
    assert_eq!(
        work.immutability_point_reads as u64,
        newest.state.leaf_count
    );
    assert!(work.delta_rows_examined > 0);
    let (basis, stored_cp) = bundle_basis(&h.db, &h.ctx(), &h.book, newest, &h.signer)
        .unwrap()
        .unwrap();
    assert_eq!(
        AccumulatorState::of_journal(&basis, newest.state.prev_state_oid),
        newest.state
    );
    assert_eq!(
        stored_cp,
        fa_notary::stored_checkpoint(&h.db, &h.ctx(), &h.book, newest, &h.signer)
            .unwrap()
            .unwrap()
    );
}

#[test]
fn shared_accumulator_prefixes_preserve_both_legacy_coverage_upgrades() {
    let mut h = harness();
    let (uncovered_access, _) = access_events::record_access(&mut h, "before both upgrades");
    let old = Journal::read(&h.db, &h.book, None, None).unwrap().unwrap();
    let entries_only = h.plant_checkpoint(old, None, None).stored;
    let evidence = record_evidence(&mut h);
    let middle = Journal::read(&h.db, &h.book, None, Some(entries_only.state.through_seq))
        .unwrap()
        .unwrap();
    assert!(middle.leaf_index(evidence.review).is_some());
    let evidence_only = h
        .plant_checkpoint(middle, Some(entries_only.oid), None)
        .stored;
    let (covered_access, _) = access_events::record_access(&mut h, "after access upgrade boundary");
    let newest = h.checkpoint();
    let selected = Journal::read_with_boundaries(
        &h.db,
        &h.book,
        Some(newest.state.through_seq),
        newest.state.evidence_after,
        newest.state.access_after,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        newest.state.evidence_after,
        Some(entries_only.state.through_seq)
    );
    assert_eq!(
        newest.state.access_after,
        Some(evidence_only.state.through_seq)
    );
    assert!(
        selected
            .leaf_index(uncovered_access.vid().unwrap())
            .is_none()
    );
    assert!(selected.leaf_index(covered_access.vid().unwrap()).is_some());
    let expected = literal_chain_records(&h);
    let (verified, work) =
        fa_notary::verify_accumulator_counted(&h.db, &h.ctx(), &h.book, &h.signer).unwrap();
    assert!(verified.is_green(), "{verified:?}");
    assert_eq!(verified.states, expected);
    assert_eq!(work.shared_prefixes, 3, "{work:?}");
    assert_eq!(work.journal_full_reads, 1, "{work:?}");
    assert_eq!(work.journal_records_decoded as u64, newest.state.leaf_count);
}

#[test]
fn accumulator_shared_observation_refolds_after_rewrite_and_restoration() {
    for change in ["payload", "digest", "book", "label", "unrelated property"] {
        let mut h = harness();
        let target = h.post(h.rent, 400, b"restored-source");
        h.checkpoint();
        h.post(h.utilities, 50, b"later-source");
        h.checkpoint();
        let original = h.db.vertex(target).unwrap().unwrap();
        let key = match change {
            "payload" => property::FA_PAYLOAD,
            "digest" => property::FA_DIGEST,
            "book" => property::BOOK_ID,
            _ => property::CODE,
        };
        let mut attack = WriteBatch::new(relation::DERIVED_FROM);
        let mut restore = WriteBatch::new(relation::DERIVED_FROM);
        if change == "label" {
            attack.set_vertex_label(target, label::ENTRY, false);
            restore.set_vertex_label(target, label::ENTRY, true);
        } else {
            attack.set_vertex_property(
                target,
                key,
                Some(CanonicalScalar::bytes(b"raw-store mutation".to_vec()).unwrap()),
            );
            restore.set_vertex_property(
                target,
                key,
                fa_journal::rows::prop(&original, key).cloned(),
            );
        }
        h.write_raw(attack);
        h.write_raw(restore);
        let expected = literal_chain_records(&h);
        let (verified, work) =
            fa_notary::verify_accumulator_counted(&h.db, &h.ctx(), &h.book, &h.signer).unwrap();
        assert_eq!(verified.states, expected, "{change}: {work:?}");
        assert_eq!(work.shared_prefixes, 0, "{change}: {work:?}");
        assert_eq!(work.literal_prefixes, 2, "{change}: {work:?}");
        assert!(work.delta_rows_examined > 0, "{change}: {work:?}");
    }
}

#[test]
fn accumulator_shared_observation_cannot_hide_a_deleted_old_record() {
    let mut h = harness();
    let target = h.post(h.rent, 75, b"old-deleted-source");
    let old = h.checkpoint();
    h.post(h.utilities, 20, b"new-a");
    h.post(h.rent, 30, b"new-b");
    let mut attack = WriteBatch::new(relation::DERIVED_FROM);
    attack.delete_vertex(target);
    h.write_raw(attack);
    let latest = Journal::read_with_boundaries(
        &h.db,
        &h.book,
        None,
        old.state.evidence_after,
        old.state.access_after,
    )
    .unwrap()
    .unwrap();
    assert!(latest.leaf_index(target).is_none());
    assert!(latest.len() > old.state.leaf_count);
    h.plant_checkpoint(latest, Some(old.oid), None);
    let expected = literal_chain_records(&h);
    let (verified, work) =
        fa_notary::verify_accumulator_counted(&h.db, &h.ctx(), &h.book, &h.signer).unwrap();
    assert_eq!(verified.states, expected);
    assert!(!verified.is_green());
    assert!(verified.states[0].finding.is_none());
    assert!(
        verified.states[1]
            .finding
            .as_ref()
            .unwrap()
            .contains("was retired or is absent")
    );
    assert_eq!(work.shared_prefixes, 0, "{work:?}");
    assert_eq!(work.literal_prefixes, 2, "{work:?}");
    assert!(work.delta_rows_examined > 0, "{work:?}");
}

#[test]
fn accumulator_shared_observation_requires_a_complete_retained_delta_window() {
    let vfs = MemVfs::new().unwrap();
    let mut h = harness_with_vfs(None, Some(vfs.clone()));
    h.post(h.rent, 10, b"before-reopen");
    let first = h.checkpoint();
    h.tick(50_000, true);
    h.post(h.utilities, 11, b"after-first-checkpoint");
    h.checkpoint();
    let ctx = h.ctx();
    let (before, work) =
        fa_notary::verify_accumulator_counted(&h.db, &ctx, &h.book, &h.signer).unwrap();
    assert!(before.is_green(), "{before:?}");
    assert_eq!(work.shared_prefixes, 2, "{work:?}");
    let Harness {
        runtime,
        db,
        book,
        signer,
        ..
    } = h;
    drop(db);
    let mut reopened = runtime
        .block_on(Database::open_with_vfs(
            &ctx.commit(),
            vfs.clone(),
            vfs.database_dir(),
            harness_keys(),
        ))
        .unwrap();
    assert!(reopened.delta_since(first.state.through_seq).is_err());
    let (literal, work) =
        fa_notary::verify_accumulator_counted(&reopened, &ctx, &book, &signer).unwrap();
    assert_eq!(literal, before);
    assert_eq!(work.shared_prefixes, 0, "{work:?}");
    assert_eq!(work.literal_prefixes, 2, "{work:?}");
    assert_eq!(work.delta_rows_examined, 0, "{work:?}");
    runtime
        .block_on(reopened.ensure_delta_window(&ctx.commit(), first.state.through_seq))
        .unwrap();
    let (restored, work) =
        fa_notary::verify_accumulator_counted(&reopened, &ctx, &book, &signer).unwrap();
    assert_eq!(restored, before);
    assert_eq!(work.shared_prefixes, 2, "{work:?}");
    assert_eq!(work.journal_full_reads, 1, "{work:?}");
}

#[test]
fn sequential_checkpoints_share_single_journal_scan_and_tampered_predecessor_falls_back_to_refusal()
{
    let mut h = harness();
    h.post(h.rent, 100, b"cp-shared-1");
    let ctx = h.ctx();
    let (first_res, first_work) = h
        .runtime
        .block_on(fa_notary::checkpoint_counted(
            &mut h.db, &ctx, &h.book, &h.signer,
        ))
        .unwrap();
    let first = first_res.expect("first checkpoint succeeds");
    assert_eq!(first_work.journal_full_reads, 1, "{first_work:?}");
    assert_eq!(first_work.shared_prefixes, 0, "{first_work:?}");

    h.post(h.utilities, 250, b"cp-shared-2");
    let (second_res, second_work) = h
        .runtime
        .block_on(fa_notary::checkpoint_counted(
            &mut h.db, &ctx, &h.book, &h.signer,
        ))
        .unwrap();
    let second = second_res.expect("second checkpoint succeeds");
    assert!(second.stored.state.leaf_count > first.stored.state.leaf_count);
    assert_eq!(second_work.journal_full_reads, 1, "{second_work:?}");
    assert_eq!(second_work.shared_prefixes, 1, "{second_work:?}");
    assert_eq!(second_work.literal_prefixes, 0, "{second_work:?}");

    // Tamper with the stored checkpoint signature of the latest state: the
    // shared predecessor check rejects it, falls back to the literal verifier,
    // and refuses publication with exit 8 (CHECKPOINT_INVALID).
    let cp_vid = checkpoint_vid(&second.stored.oid);
    let cp_row = h.db.vertex(cp_vid).unwrap().expect("stored checkpoint");
    let mut tampered_bytes = match fa_journal::rows::prop(&cp_row, property::FA_PAYLOAD) {
        Some(CanonicalScalar::Bytes(bytes)) => bytes.as_slice().to_vec(),
        other => panic!("unexpected checkpoint payload scalar: {other:?}"),
    };
    let last_idx = tampered_bytes.len() - 1;
    tampered_bytes[last_idx] ^= 0x01;
    let mut batch = WriteBatch::new(relation::CHECKPOINTS);
    batch.set_vertex_property(
        cp_vid,
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(tampered_bytes).unwrap()),
    );
    h.write_raw(batch);

    h.post(h.rent, 300, b"cp-shared-3");
    let (third_res, third_work) = h
        .runtime
        .block_on(fa_notary::checkpoint_counted(
            &mut h.db, &ctx, &h.book, &h.signer,
        ))
        .unwrap();
    let refusal = third_res.expect_err("tampered predecessor checkpoint must refuse");
    assert_eq!(refusal.code, code::CHECKPOINT_INVALID);
    assert_eq!(refusal.exit, fa_journal::refusal::exit::VERIFICATION);
    assert_eq!(third_work.shared_prefixes, 0, "{third_work:?}");
    assert_eq!(third_work.literal_prefixes, 1, "{third_work:?}");
}

#[test]
fn carried_accumulator_extends_without_full_scan_and_still_refuses_tampering() {
    let mut h = harness();
    let ctx = h.ctx();
    let mut memo = fa_notary::CarriedAccumulator::default();

    let empty_head = fa_journal::op_witness::begin();
    assert!(latest(&h.db, None).unwrap().is_none());
    assert_eq!(empty_head.finish().point_reads, 1);
    let first_entry = h.post(h.rent, 100, b"cp-carried-1");
    let g1 = fa_journal::op_witness::begin();
    let (first_res, first_work) = h
        .runtime
        .block_on(fa_notary::checkpoint_carried_counted(
            &mut h.db, &ctx, &h.book, &h.signer, &mut memo,
        ))
        .unwrap();
    let raw1 = g1.finish();
    let first = first_res.expect("first carried checkpoint");
    assert_eq!(first_work.journal_full_reads, 1);
    assert_eq!(raw1.vertex_scans, 1);
    assert!(
        u64::from(raw1.point_reads) > first_work.immutability_point_reads as u64,
        "cold checkpoint must count the publication root and every checked leaf: {raw1:?}, {first_work:?}"
    );
    let populated_head = fa_journal::op_witness::begin();
    assert_eq!(latest(&h.db, None).unwrap().unwrap().oid, first.stored.oid);
    assert_eq!(populated_head.finish().point_reads, 2);

    // Second sequential checkpoint extends incrementally from delta_since with
    // zero full-book vertex scans and matches independent verification.
    let second_entry = h.post(h.rent, 200, b"cp-carried-2");
    let g2 = fa_journal::op_witness::begin();
    let (second_res, second_work) = h
        .runtime
        .block_on(fa_notary::checkpoint_carried_counted(
            &mut h.db, &ctx, &h.book, &h.signer, &mut memo,
        ))
        .unwrap();
    let raw2 = g2.finish();
    let second = second_res.expect("second carried checkpoint");
    assert_eq!(second_work.journal_full_reads, 0, "{second_work:?}");
    assert_eq!(raw2.vertex_scans, 0, "{raw2:?}");
    assert_eq!(raw2.scanned_rows, 0, "{raw2:?}");
    assert_eq!(
        raw2.point_reads, 2,
        "publication root and predecessor: {raw2:?}"
    );
    assert_eq!(second_work.journal_records_decoded, 1);
    let direct = fa_journal::op_witness::begin();
    assert!(
        fa_journal::op_witness::vertex_at(&h.db, second_entry, first.stored.state.through_seq)
            .unwrap()
            .is_none()
    );
    let birth =
        fa_journal::op_witness::vertex_at(&h.db, second_entry, second.stored.state.through_seq)
            .unwrap()
            .unwrap();
    assert_eq!(birth.created_at, second.stored.state.through_seq);
    assert_eq!(
        direct.finish().point_reads,
        2,
        "count both the miss and the birth lookup"
    );
    assert_eq!(second.stored.state.prev_state_oid, Some(first.stored.oid));
    assert_eq!(
        second.stored.state.leaf_count,
        first.stored.state.leaf_count + 1
    );
    let verified = verify_accumulator(&h.db, &ctx, &h.book, &h.signer).unwrap();
    assert!(verified.is_green(), "{verified:?}");

    // Switching to a different signing key with a warm CarriedAccumulator must
    // invalidate the carried fast path, fall back to literal verification, and
    // refuse with CHECKPOINT_INVALID rather than trusting the cached checkpoint.
    let wrong_signer = fa_notary::SigningKey::from_seed(&[0x77; 32]);
    let (wrong_key_res, wrong_key_work) = h
        .runtime
        .block_on(fa_notary::checkpoint_carried_counted(
            &mut h.db,
            &ctx,
            &h.book,
            &wrong_signer,
            &mut memo,
        ))
        .unwrap();
    let wrong_key_refusal =
        wrong_key_res.expect_err("wrong signing key must refuse even with warm CarriedAccumulator");
    assert_eq!(wrong_key_refusal.code, code::CHECKPOINT_INVALID);
    assert_eq!(
        wrong_key_refusal.exit,
        fa_journal::refusal::exit::VERIFICATION
    );
    assert!(
        wrong_key_work.journal_full_reads >= 1,
        "wrong signer must fall back off the zero-scan carried path: {wrong_key_work:?}"
    );

    // Re-warm the memo with the genuine signer, then plant raw-store tamper of
    // the first entry; it must invalidate the memo, fall back, and refuse.
    h.post(h.rent, 250, b"cp-carried-2b");
    let (rewarm_res, _) = h
        .runtime
        .block_on(fa_notary::checkpoint_carried_counted(
            &mut h.db, &ctx, &h.book, &h.signer, &mut memo,
        ))
        .unwrap();
    rewarm_res.expect("re-warm carried checkpoint with genuine signer");

    // Planted raw-store tamper of the first entry must invalidate the memo,
    // fall back to literal verification, and refuse with ACCUMULATOR_DRIFT.
    let mut tamper = WriteBatch::new(relation::IN_PERIOD);
    tamper.set_vertex_property(
        first_entry,
        property::FA_DIGEST,
        Some(CanonicalScalar::bytes(vec![0xEE; 32]).unwrap()),
    );
    h.write_raw(tamper);
    h.post(h.rent, 300, b"cp-carried-3");
    let (third_res, _third_work) = h
        .runtime
        .block_on(fa_notary::checkpoint_carried_counted(
            &mut h.db, &ctx, &h.book, &h.signer, &mut memo,
        ))
        .unwrap();
    let refusal = third_res.expect_err("tampered entry must refuse even with CarriedAccumulator");
    assert_eq!(refusal.code, code::ACCUMULATOR_DRIFT);
    assert_eq!(refusal.exit, fa_journal::refusal::exit::VERIFICATION);
}

#[path = "notary/access_events.rs"]
mod access_events;

#[test]
fn carried_checkpoint_reads_stay_flat_with_depth_and_refuse_a_changed_ancestor() {
    let mut h = harness();
    let ctx = h.ctx();
    let mut literal = harness();
    let literal_ctx = literal.ctx();
    let mut memo = fa_notary::CarriedAccumulator::default();
    let mut reads = Vec::new();
    let mut first_state = None;
    let mut latest_tick = None;
    for index in 0..7u8 {
        // Exercise posted, time-only (corroborated and uncorroborated) and empty
        // suffixes against a separate book that re-derives the signed fields from
        // the whole journal.
        let (entries, scope_rebuilds) = match index {
            2 | 5 => {
                let tick = h.tick(100 + u64::from(index), index == 2);
                literal.tick(100 + u64::from(index), index == 2);
                latest_tick = Some(Oid(tick.entry_ref.entry_digest));
                (1, 0)
            }
            3 | 6 => (0, 0),
            _ => {
                h.post(h.rent, 100, &[b'd', index]);
                literal.post(literal.rent, 100, &[b'd', index]);
                (1, 1)
            }
        };
        let meter = fa_journal::op_witness::begin();
        let (outcome, work) = h
            .runtime
            .block_on(fa_notary::checkpoint_carried_counted(
                &mut h.db, &ctx, &h.book, &h.signer, &mut memo,
            ))
            .unwrap();
        let census = meter.finish();
        let checkpoint = outcome.expect("valid checkpoint");
        let (reference, _) = literal
            .runtime
            .block_on(fa_notary::checkpoint_counted(
                &mut literal.db,
                &literal_ctx,
                &literal.book,
                &literal.signer,
            ))
            .unwrap();
        let reference = reference.expect("literal checkpoint");
        assert_eq!(checkpoint.stored.bytes, reference.stored.bytes);
        assert_eq!(checkpoint.checkpoint.bytes, reference.checkpoint.bytes);
        assert_eq!(
            checkpoint.checkpoint.checkpoint.body.time_evidence_oid,
            latest_tick
        );
        assert_eq!(checkpoint.leaf_kinds, reference.leaf_kinds);
        assert_eq!(work.publication_scope_rebuilds, scope_rebuilds);
        if index == 0 {
            first_state = Some(checkpoint.stored.vid);
        } else {
            assert_eq!(work.publication_time_entries, entries);
            assert_eq!(work.journal_full_reads, 0, "{work:?}");
            assert_eq!(census.vertex_scans, 0, "{census:?}");
            reads.push(census.point_reads);
        }
    }
    let mut change = WriteBatch::new(relation::DERIVED_FROM);
    change.set_vertex_property(
        first_state.unwrap(),
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(vec![0x77; 8]).unwrap()),
    );
    h.write_raw(change);
    let head = h.db.frontier().unwrap();
    let (outcome, work) = h
        .runtime
        .block_on(fa_notary::checkpoint_carried_counted(
            &mut h.db, &ctx, &h.book, &h.signer, &mut memo,
        ))
        .unwrap();
    let refusal = outcome.expect_err("a changed ancestor invalidates the cached chain");
    assert_eq!(refusal.code, code::ACCUMULATOR_DRIFT);
    assert_eq!(work.journal_full_reads, 1);
    assert_eq!(h.db.frontier().unwrap(), head);
    assert_eq!(reads, [2; 6]);
}

#[test]
fn carried_checkpoint_requires_the_same_signed_publication_on_an_identical_accounting_prefix() {
    let mut source = harness();
    let mut other = harness();
    source.post(source.rent, 100, b"same-entry");
    other.post(other.rent, 100, b"same-entry");
    let source_ctx = source.ctx();
    let other_ctx = other.ctx();
    let mut memo = fa_notary::CarriedAccumulator::default();
    let (source_result, _) = source
        .runtime
        .block_on(fa_notary::checkpoint_carried_counted(
            &mut source.db,
            &source_ctx,
            &source.book,
            &source.signer,
            &mut memo,
        ))
        .unwrap();
    let source_checkpoint = source_result.unwrap();
    let other_key = fa_notary::SigningKey::from_seed(&[0x77; 32]);
    let (other_result, _) = other
        .runtime
        .block_on(fa_notary::checkpoint_counted(
            &mut other.db,
            &other_ctx,
            &other.book,
            &other_key,
        ))
        .unwrap();
    let other_checkpoint = other_result.unwrap();
    assert_eq!(source_checkpoint.stored, other_checkpoint.stored);
    assert_ne!(
        source_checkpoint.checkpoint.bytes,
        other_checkpoint.checkpoint.bytes
    );
    let head = other.db.frontier().unwrap();
    let (next, work) = other
        .runtime
        .block_on(fa_notary::checkpoint_carried_counted(
            &mut other.db,
            &other_ctx,
            &other.book,
            &source.signer,
            &mut memo,
        ))
        .unwrap();
    assert_eq!(next.unwrap_err().code, code::CHECKPOINT_INVALID);
    let (literal, literal_work) = other
        .runtime
        .block_on(fa_notary::checkpoint_counted(
            &mut other.db,
            &other_ctx,
            &other.book,
            &source.signer,
        ))
        .unwrap();
    assert_eq!(literal.unwrap_err().code, code::CHECKPOINT_INVALID);
    assert_eq!(work.shared_prefixes, 0);
    assert_eq!(work.literal_prefixes, 1);
    assert_eq!(work.journal_full_reads, literal_work.journal_full_reads);
    assert_eq!(other.db.frontier().unwrap(), head);
}

const TOTALS_KEY: [u8; 32] = [0x42; 32];

/// fa-r8zg.55 over fa-u3zf: a checkpoint that commits the totals index reads
/// as little of the book as one that does not, until the chart or the unit
/// table changes.
#[test]
fn carried_totals_read_the_chart_again_only_when_it_changed() {
    let mut h = harness();
    let mut memo = fa_notary::CarriedAccumulator::default();
    let schema = Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap();
    let march = DateDay::from_ymd(2026, 3, 1).unwrap();

    h.post(h.rent, 100, b"first");
    assert!(h.totals_checkpoint(&mut memo, &TOTALS_KEY).vertex_scans > 0);
    for index in 0..3u8 {
        h.post(h.utilities, 200 + i128::from(index), &[b'o', index]);
        let census = h.totals_checkpoint(&mut memo, &TOTALS_KEY);
        assert_eq!(census.vertex_scans, 0, "{census:?}");
        assert_eq!(census.point_reads, 2, "{census:?}");
    }

    // The new account has a leaf of its own, and an entry already uses it.
    let insurance = AccountSpec {
        code: "6100".into(),
        name: "Insurance".into(),
        account_type: 5,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(h.usd),
        parent_code: None,
        limit: None,
    };
    let ctx = h.ctx();
    let description = seal_text(&h, "open insurance");
    h.runtime
        .block_on(open_account(
            &mut h.db,
            &ctx,
            &h.book,
            &insurance,
            march,
            None,
            PRINCIPAL,
            march,
            b"open-6100",
            description,
            &schema,
        ))
        .expect("kernel")
        .expect("opened");
    h.post(account_vid(h.book.book_id, "6100"), 300, b"insured");
    assert!(h.totals_checkpoint(&mut memo, &TOTALS_KEY).vertex_scans > 0);
    h.post(account_vid(h.book.book_id, "6100"), 301, b"insured-2");
    assert_eq!(
        h.totals_checkpoint(&mut memo, &TOTALS_KEY).vertex_scans,
        0,
        "the new chart is carried on"
    );

    // A new unit is part of the unit table that the root commits.
    let points = AddUnitRequest {
        code: "POINTS".into(),
        scale: 0,
        kind: fa_money::UnitKind::Custom,
        rounding_default: fa_money::RoundingLaw::HalfEven,
    };
    let description = seal_text(&h, "loyalty points");
    h.runtime
        .block_on(add_unit(
            &mut h.db,
            &ctx,
            &h.book,
            &points,
            PRINCIPAL,
            b"add-points",
            description,
            &schema,
        ))
        .expect("kernel")
        .expect("registered");
    assert!(h.totals_checkpoint(&mut memo, &TOTALS_KEY).vertex_scans > 0);

    // An account row changed behind the journal's back is read, and refused.
    let mut tamper = WriteBatch::new(relation::IN_BOOK);
    tamper.set_vertex_property(
        h.rent,
        property::CODE,
        Some(CanonicalScalar::ucs_basic_text("6001").unwrap()),
    );
    h.write_raw(tamper);
    let head = h.db.frontier().unwrap();
    let refused = h
        .runtime
        .block_on(fa_notary::checkpoint_carried_with_totals_counted(
            &mut h.db,
            &ctx,
            &h.book,
            &h.signer,
            &mut memo,
            &TOTALS_KEY,
        ));
    let Err(KernelError::Corrupt(what)) = refused else {
        panic!("a rewritten account row stops the checkpoint");
    };
    assert!(what.contains("`6000`"), "{what}");
    assert_eq!(h.db.frontier().unwrap(), head);
}

/// Verifying a chain counts every entry once more, not once per checkpoint.
#[test]
fn verifying_carried_totals_scans_the_book_as_often_for_two_checkpoints_as_for_eight() {
    let mut h = harness();
    let ctx = h.ctx();
    let mut memo = fa_notary::CarriedAccumulator::default();
    let mut scans = Vec::new();
    for index in 0..8u8 {
        h.post(h.rent, 100 + i128::from(index), &[b'v', index]);
        h.totals_checkpoint(&mut memo, &TOTALS_KEY);
        if index != 1 && index != 7 {
            continue;
        }
        let meter = fa_journal::op_witness::begin();
        let (verified, work) = fa_notary::verify_accumulator_with_totals_counted(
            &h.db,
            &ctx,
            &h.book,
            &h.signer,
            Some(&TOTALS_KEY),
        )
        .unwrap();
        scans.push(meter.finish().vertex_scans);
        assert!(verified.is_green(), "{verified:?}");
        assert_eq!(work.shared_prefixes, usize::from(index) + 1, "{work:?}");
        assert_eq!(work.literal_prefixes, 0, "{work:?}");
    }
    assert_eq!(scans[0], scans[1], "{scans:?}");

    // Another key gives other roots, for old and new checkpoints alike.
    let (foreign, _) = fa_notary::verify_accumulator_with_totals_counted(
        &h.db,
        &ctx,
        &h.book,
        &h.signer,
        Some(&[0x43; 32]),
    )
    .unwrap();
    assert!(!foreign.is_green());
}
