//! AccessEvent coverage of the signed accumulator (fa-0hs4.12).

use super::*;
use fa_model::{AccessEvent, AccessRecord};

// The facade integration test records through Book::record_access. This
// fixture writes the same canonical native object so it can plant deliberate
// raw-store corruption without adding a facade dependency to the Notary.
pub(super) fn record_access(h: &mut Harness, command: &str) -> (AccessEvent, CommitSeq) {
    let event = AccessEvent {
        book_id: h.book.book_id,
        record: AccessRecord {
            principal: VId(71),
            principal_name: "examiner".into(),
            capability_commitment: [0x71; 32],
            ops: vec!["read".into()],
            command: command.into(),
            request_digest: fa_model::domain_digest(b"test:access-request", &[command.as_bytes()]),
        },
        observed_at: h.db.frontier().unwrap(),
    };
    let mut properties = vec![
        (
            property::FA_PAYLOAD,
            CanonicalScalar::bytes(event.canonical_bytes().unwrap()).unwrap(),
        ),
        (
            property::FA_DIGEST,
            CanonicalScalar::bytes(event.digest().unwrap().to_vec()).unwrap(),
        ),
        (
            property::BOOK_ID,
            CanonicalScalar::bytes(event.book_id.0.to_vec()).unwrap(),
        ),
    ];
    properties.sort_by_key(|(key, _)| key.0);
    let mut batch = WriteBatch::new(relation::DERIVED_FROM);
    batch.create_vertex(event.vid().unwrap(), vec![label::ACCESS_EVENT], properties);
    h.write_raw(batch);
    (event, h.db.frontier().unwrap())
}

fn selected(h: &Harness, state: &AccumulatorState) -> Journal {
    Journal::read_with_boundaries(
        &h.db,
        &h.book,
        Some(state.through_seq),
        state.evidence_after,
        state.access_after,
    )
    .unwrap()
    .unwrap()
}

// Construct a correctly framed, deliberately incomplete prefix. Keeping all
// envelopes isolates payload omission; removing both isolates leaf omission.
fn omit_access(journal: &Journal, omitted: usize, omit_envelope: bool) -> Vec<u8> {
    let leaves: Vec<_> = journal
        .leaves
        .iter()
        .enumerate()
        .filter(|(index, _)| !omit_envelope || *index != omitted)
        .collect();
    let mut writer = Writer::new();
    writer.bytes(fa_notary::prefix::PREFIX_FORMAT_V2);
    journal.statement().encode(&mut writer);
    writer.list(&leaves, |writer, (_, leaf)| {
        writer.bytes(&leaf.envelope_bytes);
    });
    writer.u32(u32::try_from(journal.leaves.len() - 1).unwrap());
    let mut emitted = 0;
    for (index, leaf) in journal.leaves.iter().enumerate() {
        if index == omitted {
            continue;
        }
        let claimed_index = if omit_envelope { emitted } else { index };
        writer
            .u64(u64::try_from(claimed_index).unwrap())
            .u32(u32::try_from(leaf.proposal_len).unwrap())
            .bytes(&leaf.payload);
        emitted += 1;
    }
    writer.finish().unwrap()
}

#[test]
fn access_payloads_and_omissions_are_checked_offline_without_changing_balances() {
    let mut h = harness();
    h.post(h.rent, 500, b"access-covered-expense");
    let (first, _) = record_access(&mut h, "statement");
    let (second, _) = record_access(&mut h, "access log");
    let published = h.checkpoint();
    let trusted = outsider_checkpoint(&published);
    let journal = selected(&h, &published.state);
    let first_index = journal.leaf_index(first.vid().unwrap()).unwrap();
    let second_index = journal.leaf_index(second.vid().unwrap()).unwrap();
    assert!(first_index < second_index);
    assert_eq!(
        published.state.access_after,
        Some(fa_notary::state::FIRST_COMMIT)
    );
    for index in [first_index, second_index] {
        let leaf = &journal.leaves[index];
        assert_eq!(leaf.envelope.kind, fa_notary::journal::KIND_ACCESS_EVENT);
        assert_eq!(leaf.proposal_len, leaf.payload.len());
        assert!(leaf.envelope.effective_day.is_none());
        assert!(leaf.envelope.account_vids.is_empty());
        assert!(leaf.envelope.unit_ids.is_empty());
    }
    let proof = fa_notary::prefix::prove_prefix_with_records(&h.db, &h.book, &published.state)
        .unwrap()
        .unwrap();
    fa_verify::proof::production::derivation::verify_prefix_with_records(&proof, &trusted)
        .expect("both access payloads independently rebuild their authenticated leaves");
    for omit_envelope in [false, true] {
        assert!(
            fa_verify::proof::production::derivation::verify_prefix_with_records(
                &omit_access(&journal, first_index, omit_envelope),
                &trusted,
            )
            .is_err(),
            "omitting an access record cannot claim a complete prefix"
        );
    }
    let balance = prove_balance(&h.db, &h.book, &published.state, h.rent, h.usd.0, None)
        .unwrap()
        .unwrap();
    let verified = fa_verify::verify_balance(&balance, &trusted).unwrap();
    assert_eq!((verified.claim.debits, verified.claim.credits), (500, 0));
    assert_eq!(verified.contributing.len(), 1);
    assert!(
        verify_accumulator(&h.db, &h.ctx(), &h.book, &h.signer)
            .unwrap()
            .is_green()
    );
}

/// fa-472t: selecting one entry still transports every prefix payload when
/// an independently recomputed balance is requested. The canonical manifest
/// and graded verifier output must expose that wider disclosure, including
/// actual out-of-scope postings, custody/evidence records and principal names
/// in access events, without weakening the balance proof.
#[test]
fn scoped_bundle_discloses_only_what_its_manifest_states() {
    let mut h = harness();
    let evidence = record_evidence(&mut h);
    let unrelated = h.post(h.utilities, 900, b"unrelated-disclosed-posting");
    let (access, _) = record_access(&mut h, "confidential access history");
    let stored = h.checkpoint();
    let journal = selected(&h, &stored.state);
    let kinds: std::collections::BTreeSet<_> =
        journal.leaves.iter().map(|l| l.envelope.kind).collect();
    assert_eq!(kinds, std::collections::BTreeSet::from([1, 2, 3, 4, 5, 6]));
    assert!(journal.leaf_index(unrelated).is_some());
    assert!(journal.leaf_index(access.vid().unwrap()).is_some());
    for scope in [
        BundleScope::Entries(vec![evidence.entry]),
        BundleScope::Index(ScopeRequest::Account {
            account: h.rent,
            from: day(1),
            to: day(31),
        }),
    ] {
        let request = BundleRequest {
            scope,
            balances: vec![balance(h.rent, h.usd, None), balance(h.cash, h.usd, None)],
            inline_documents: false,
        };
        let bundle = h.bundle(&stored, &request).unwrap();
        assert_eq!(h.bundle(&stored, &request).unwrap(), bundle);
        let receipt = h.receipt(&bundle, h.db.frontier().unwrap());
        let report =
            fa_verify::verify_bundle(&bundle.bytes, &[h.signer.public_key()], Some(&receipt))
                .unwrap();
        assert!(report.verified(), "{:?}", report.checks);
        assert_eq!(report.summary.format, (1, 2));
        assert_eq!(report.summary.entries, 1);
        assert_eq!(report.summary.balances.len(), 2);
        assert_eq!(report.manifest.leaf_count, journal.leaves.len() as u64);
        let disclosure = report
            .checks
            .iter()
            .find(|c| c.check == "payload_disclosure")
            .unwrap();
        assert_eq!(disclosure.grade, fa_verify::Grade::Pass);
        assert_eq!(disclosure.scope, "whole_checkpoint_prefix");
        let md = fa_verify::bundle::manifest_md(&report.manifest, &report.summary);
        assert!(bundle.bytes.ends_with(md.as_bytes()));
        assert!(
            md.contains(&format!(
                "all {} distinct checkpoint journal record payloads",
                journal.leaves.len()
            )),
            "{md}"
        );
        assert!(
            md.contains(
                "including records outside the entry selection, evidence and access records"
            ),
            "{md}"
        );
        for leaf in &journal.leaves {
            assert!(
                bundle
                    .bytes
                    .windows(leaf.payload.len())
                    .any(|b| b == leaf.payload),
                "payload of leaf {:?} must be disclosed and authenticated by the balance proof",
                leaf.vid
            );
        }
    }
}

#[test]
fn access_event_rewrite_after_checkpoint_is_detected() {
    for change in [
        "payload and recomputed digest",
        "delete",
        "relabel",
        "extra label",
        "digest",
        "book mirror",
    ] {
        let mut h = harness();
        let (event, _) = record_access(&mut h, "statement");
        let vid = event.vid().unwrap();
        let old = h.checkpoint();
        let trusted = outsider_checkpoint(&old);
        let saved = prove_inclusion(&h.db, &h.book, &old.state, vid, true)
            .unwrap()
            .unwrap();
        let before = selected(&h, &old.state);
        let mut batch = WriteBatch::new(relation::DERIVED_FROM);
        match change {
            "payload and recomputed digest" => {
                let mut forged = event.clone();
                forged.record.principal = VId(event.record.principal.0 + 1);
                let payload = forged.canonical_bytes().unwrap();
                assert_eq!(AccessEvent::decode(&payload).unwrap(), forged);
                batch.set_vertex_property(
                    vid,
                    property::FA_PAYLOAD,
                    Some(CanonicalScalar::bytes(payload).unwrap()),
                );
                batch.set_vertex_property(
                    vid,
                    property::FA_DIGEST,
                    Some(CanonicalScalar::bytes(forged.digest().unwrap().to_vec()).unwrap()),
                );
            }
            "delete" => {
                batch.delete_vertex(vid);
            }
            "relabel" => {
                batch.set_vertex_label(vid, label::ACCESS_EVENT, false);
            }
            "extra label" => {
                batch.set_vertex_label(vid, label::ENTRY, true);
            }
            "digest" => {
                batch.set_vertex_property(
                    vid,
                    property::FA_DIGEST,
                    Some(CanonicalScalar::bytes(vec![0xee; 32]).unwrap()),
                );
            }
            "book mirror" => {
                batch.set_vertex_property(
                    vid,
                    property::BOOK_ID,
                    Some(CanonicalScalar::bytes(vec![0xee; 16]).unwrap()),
                );
            }
            _ => unreachable!(),
        };
        h.write_raw(batch);
        let attacked_head = h.db.frontier().unwrap();
        assert_eq!(
            selected(&h, &old.state),
            before,
            "historical snapshots still exist"
        );
        let found = verify_accumulator(&h.db, &h.ctx(), &h.book, &h.signer).unwrap();
        assert!(!found.is_green(), "{change}: {found:?}");
        assert!(
            found.states.iter().any(|state| state
                .finding
                .as_deref()
                .is_some_and(|finding| finding.contains(&format!("{:032x}", vid.0)))),
            "{change}: the finding identifies the corrupted access event: {found:?}"
        );
        for refused in [
            prove_inclusion(&h.db, &h.book, &old.state, vid, true),
            fa_notary::prefix::prove_prefix_with_records(&h.db, &h.book, &old.state),
        ] {
            let refusal = refused.unwrap().unwrap_err();
            assert_eq!(refusal.code, code::ACCUMULATOR_DRIFT, "{change}");
            assert_eq!(refusal.exit, exit::VERIFICATION, "{change}");
        }
        assert_eq!(
            h.checkpoint_refusal().code,
            code::ACCUMULATOR_DRIFT,
            "{change}"
        );
        assert_eq!(
            h.db.frontier().unwrap(),
            attacked_head,
            "refusals publish nothing"
        );
        fa_verify::verify_inclusion(&saved, &trusted)
            .expect("a previously saved proof remains valid historical evidence");
    }
}

#[test]
fn legacy_checkpoint_keeps_its_bytes_and_access_coverage_starts_at_its_prefix() {
    let mut h = harness();
    let (uncovered, _) = record_access(&mut h, "legacy read");
    let legacy = h.plant_first_checkpoint(h.db.frontier().unwrap(), None);
    let legacy_bytes = legacy.stored.bytes.clone();
    assert_eq!(legacy.stored.state.access_after, None);
    assert_eq!(&legacy_bytes[2..4], &1u16.to_le_bytes());
    assert!(
        selected(&h, &legacy.stored.state)
            .leaf_index(uncovered.vid().unwrap())
            .is_none()
    );

    let (covered, _) = record_access(&mut h, "covered read");
    let next = h.checkpoint();
    assert_eq!(
        next.state.access_after,
        Some(legacy.stored.state.through_seq)
    );
    assert_eq!(
        next.state.evidence_after,
        legacy.stored.state.evidence_after
    );
    let journal = selected(&h, &next.state);
    assert!(journal.leaf_index(uncovered.vid().unwrap()).is_none());
    assert!(journal.leaf_index(covered.vid().unwrap()).is_some());
    let old_anchor = outsider_checkpoint(&legacy.stored);
    let new_anchor = outsider_checkpoint(&next);
    let consistency = prove_consistency(
        &h.db,
        &h.book,
        &legacy.stored.state.statement(),
        &next.state,
    )
    .unwrap()
    .unwrap();
    fa_verify::verify_consistency(&consistency, &old_anchor, &new_anchor).unwrap();
    let retained = chain(&h.db, None).unwrap();
    assert_eq!(
        retained
            .iter()
            .find(|state| state.oid == legacy.stored.oid)
            .unwrap()
            .bytes,
        legacy_bytes
    );
    assert!(
        verify_accumulator(&h.db, &h.ctx(), &h.book, &h.signer)
            .unwrap()
            .is_green()
    );
}

fn coverage_refusal<T: core::fmt::Debug>(
    result: fa_journal::refusal::Outcome<T>,
    operation: &str,
    expected_finding: &str,
) {
    let refusal = result.unwrap().expect_err(operation);
    assert_eq!(refusal.code, code::ACCUMULATOR_DRIFT, "{operation}");
    assert_eq!(refusal.exit, exit::VERIFICATION, "{operation}");
    assert!(
        refusal.message.contains(expected_finding),
        "{operation}: {refusal:?}"
    );
}

fn assert_coverage_production_refused(
    h: &mut Harness,
    state: &AccumulatorState,
    previous: &fa_notary::Statement,
    expected_finding: &str,
) {
    let observed_at = h.db.frontier().unwrap();
    // An actual covered entry isolates coverage admission from target lookup.
    let target = selected(h, state).leaves[0].vid;
    for (operation, result) in [
        (
            "inclusion",
            prove_inclusion(&h.db, &h.book, state, target, true),
        ),
        ("prefix envelopes", prove_prefix(&h.db, &h.book, state)),
        (
            "complete prefix",
            fa_notary::prefix::prove_prefix_with_records(&h.db, &h.book, state),
        ),
        (
            "consistency",
            prove_consistency(&h.db, &h.book, previous, state),
        ),
        (
            "balance",
            prove_balance(&h.db, &h.book, state, h.rent, h.usd.0, None),
        ),
        (
            "complete balance",
            fa_notary::migration_balance::prove_balance_complete(
                &h.db, &h.book, state, h.rent, h.usd.0, None,
            ),
        ),
    ] {
        coverage_refusal(result, operation, expected_finding);
    }
    coverage_refusal(
        fa_notary::prefix::prove_suffix_with_records(
            &h.db,
            &h.book,
            previous,
            state,
            fa_notary::prefix::MAX_PREFIX_PROOF_BYTES,
        ),
        "complete suffix",
        expected_finding,
    );
    let refusal = h.checkpoint_refusal();
    assert_eq!(refusal.code, code::ACCUMULATOR_DRIFT);
    assert_eq!(refusal.exit, exit::VERIFICATION);
    assert!(refusal.message.contains(expected_finding), "{refusal:?}");
    assert_eq!(
        h.db.frontier().unwrap(),
        observed_at,
        "refusals publish nothing"
    );
}

#[test]
fn access_coverage_cannot_be_moved_forward_or_downgraded() {
    for downgrade in [false, true] {
        let mut h = harness();
        h.checkpoint();
        record_access(&mut h, "covered read");
        let covered = h.checkpoint();
        let boundary = if downgrade {
            None
        } else {
            Some(covered.state.through_seq)
        };
        let hidden = Journal::read_with_boundaries(
            &h.db,
            &h.book,
            None,
            covered.state.evidence_after,
            boundary,
        )
        .unwrap()
        .unwrap();
        let forged = AccumulatorState::of_journal(&hidden, Some(covered.oid));
        h.plant_state(&forged, Some(covered.oid));
        let found = verify_accumulator(&h.db, &h.ctx(), &h.book, &h.signer).unwrap();
        assert!(
            found.states[0]
                .finding
                .as_deref()
                .is_some_and(|finding| finding.contains("access boundary")),
            "downgrade={downgrade}: {found:?}"
        );
        assert!(
            found.states[1..]
                .iter()
                .all(|state| state.finding.is_none())
        );
        assert_coverage_production_refused(
            &mut h,
            &forged,
            &covered.state.statement(),
            "access boundary",
        );
        assert!(
            prove_prefix(&h.db, &h.book, &covered.state)
                .unwrap()
                .is_ok()
        );
    }
}

#[test]
fn an_apparently_valid_successor_cannot_hide_its_ancestors_access_downgrade() {
    for downgrade in [false, true] {
        let mut h = harness();
        h.checkpoint();
        record_access(&mut h, "covered read");
        let covered = h.checkpoint();
        let hidden = Journal::read_with_boundaries(
            &h.db,
            &h.book,
            None,
            covered.state.evidence_after,
            if downgrade {
                None
            } else {
                Some(covered.state.through_seq)
            },
        )
        .unwrap()
        .unwrap();
        let bad_ancestor = AccumulatorState::of_journal(&hidden, Some(covered.oid));
        let (bad_oid, _) = h.plant_state(&bad_ancestor, Some(covered.oid));

        // The child obeys the immediate predecessor's declared boundary. A
        // one-link admission check would miss the illegal ancestor transition.
        let next_boundary = fa_notary::state::chained_access_boundary(Some(&bad_ancestor));
        let child_journal = Journal::read_with_boundaries(
            &h.db,
            &h.book,
            None,
            bad_ancestor.evidence_after,
            Some(next_boundary),
        )
        .unwrap()
        .unwrap();
        let child = AccumulatorState::of_journal(&child_journal, Some(bad_oid));
        h.plant_state(&child, Some(bad_oid));
        assert_eq!(selected(&h, &child), child_journal);
        assert_coverage_production_refused(
            &mut h,
            &child,
            &covered.state.statement(),
            "access boundary",
        );
        assert!(
            prove_prefix(&h.db, &h.book, &covered.state)
                .unwrap()
                .is_ok()
        );
    }
}

#[test]
fn a_legacy_ancestor_cannot_claim_future_history_to_hide_later_access() {
    let mut h = harness();
    let head = h.db.frontier().unwrap();
    let legacy_journal = Journal::read(
        &h.db,
        &h.book,
        Some(head),
        Some(fa_notary::state::FIRST_COMMIT),
    )
    .unwrap()
    .unwrap();
    let mut legacy = AccumulatorState::of_journal(&legacy_journal, None);
    legacy.through_seq = CommitSeq(head.0 + 2);
    let (legacy_oid, recorded_at) = h.plant_state(&legacy, None);
    assert_eq!(recorded_at, CommitSeq(head.0 + 1));
    assert!(recorded_at < legacy.through_seq);

    // The access occurs after the legacy object was recorded, but within
    // its impossible claimed prefix. Its v1 leaf population still reproduces
    // because the old format never accumulated access events.
    let (hidden, access_recorded_at) = record_access(&mut h, "hidden future read");
    assert_eq!(access_recorded_at, legacy.through_seq);
    assert_eq!(
        AccumulatorState::of_journal(&selected(&h, &legacy), None),
        legacy
    );
    h.post(h.rent, 1, b"after-future-access-cut");

    let child_journal = Journal::read_with_boundaries(
        &h.db,
        &h.book,
        None,
        legacy.evidence_after,
        Some(legacy.through_seq),
    )
    .unwrap()
    .unwrap();
    assert!(child_journal.leaf_index(hidden.vid().unwrap()).is_none());
    let child = AccumulatorState::of_journal(&child_journal, Some(legacy_oid));
    assert!(legacy.through_seq < child.through_seq);
    assert!(recorded_at <= child.through_seq);
    assert!(legacy.leaf_count <= child.leaf_count);
    h.plant_state(&child, Some(legacy_oid));
    assert_eq!(selected(&h, &child), child_journal);

    // Both roots and both boundary choices reproduce. The ancestor's
    // actual recording time must nevertheless block every new production.
    assert_coverage_production_refused(
        &mut h,
        &child,
        &legacy.statement(),
        "coverage ancestor was recorded at",
    );
}

/// Acceptance test for `fa-r8zg.55`:
/// A totals-only bundle proving one account's balance on day D contains NOTHING
/// outside its scope — no other entry payloads, no other account codes, no
/// other amounts, no document digests, and no access-log records — except the
/// single authenticated `TimeEvidence` record needed to establish day D is over.
#[test]
fn a_totals_only_bundle_contains_nothing_outside_its_scope() {
    use fa_notary::totals::produce_totals_only_bundle;
    use fa_verify::totals::{
        DayOverStatus, TotalsBundleExpectation, TotalsIndexDerivation, day_over_cutoff_ns,
        verify_totals_bundle,
    };

    let mut h = harness();
    let k_book = [0x42u8; 32];
    // 1. Record unrelated sensitive activity: confidential document, rent/utilities entries,
    //    and an examiner access event.
    let secret_doc = h.document(b"CONFIDENTIAL_MERGER_AGREEMENT_DO_NOT_DISCLOSE", 1);
    h.evidence.push(secret_doc);
    h.evidence.sort();
    let _rent_entry = h.post_on(h.rent, 777_777, b"SECRET_RENT_777", 5, EntryClass::ORIGINAL);
    let _util_entry = h.post_on(
        h.utilities,
        888_888,
        b"SECRET_UTIL_888",
        7,
        EntryClass::ORIGINAL,
    );
    let (_access_ev, _) = record_access(&mut h, "CONFIDENTIAL_EXAMINER_AUDIT_QUERY");

    // 2. Commit one authenticated TimeEvidence tick strictly after day 2026-03-10 is over
    //    everywhere on Earth (12:00 UTC on 2026-03-11).
    let query_day = day(10);
    let tick_ns = u64::try_from(day_over_cutoff_ns(query_day, None)).unwrap() + 5_000_000;
    let _ticked = h.tick(tick_ns, true);

    // 3. Publish a real journaled minor-1 checkpoint committing `totals_index_root`
    //    and `time_evidence_oid`, and verify the accumulator chain recomputes green.
    let ctx = h.ctx();
    let published = h
        .runtime
        .block_on(fa_notary::checkpoint_with_totals(
            &mut h.db, &ctx, &h.book, &h.signer, &k_book,
        ))
        .expect("checkpoint kernel")
        .expect("minor-1 checkpoint admitted");
    assert!(
        fa_notary::verify_accumulator_with_totals(&h.db, &ctx, &h.book, &h.signer, Some(&k_book),)
            .expect("verify accumulator")
            .is_green()
    );

    // 4. Obtain the verified bundle basis and produce the totals-only bundle
    //    proving ONLY Cash ("1000") USD on day 10.
    let (journal, stored_cp) = fa_notary::bundle_basis_with_totals(
        &h.db,
        &ctx,
        &h.book,
        &published.stored,
        &h.signer,
        Some(&k_book),
    )
    .expect("basis kernel")
    .expect("basis verified");
    let bundle = produce_totals_only_bundle(
        &h.db, &h.book, &journal, &stored_cp, &k_book, "1000", "USD", query_day, false,
    )
    .expect("produce kernel")
    .expect("totals-only bundle produced");
    // The same record does not show the next day to be over: no bundle.
    let refusal = produce_totals_only_bundle(
        &h.db,
        &h.book,
        &journal,
        &stored_cp,
        &k_book,
        "1000",
        "USD",
        query_day + 1,
        false,
    )
    .expect("produce kernel")
    .expect_err("a day the clock record does not show to be over");
    assert_eq!(refusal.code, fa_notary::code::TOTALS_DAY_NOT_OVER);
    assert!(refusal.fix.contains("`fa sweep now`"), "{}", refusal.fix);
    let bundle_bytes = bundle.encode().unwrap();
    let pk = h.signer.public_key();

    // 5. Verify offline with fa-verify: exact net = -(777_777 + 888_888) = -1_666_665,
    //    premise = Signed, day is over by the book's own clock!
    let verified = verify_totals_bundle(
        &bundle_bytes,
        &[pk],
        &TotalsBundleExpectation {
            account_code: "1000".into(),
            unit_code: "USD".into(),
            day: query_day,
            utc_offset_seconds: None,
        },
    )
    .expect("totals-only bundle verifies offline");
    assert_eq!(verified.balance.net, -1_666_665);
    assert_eq!(verified.balance.debits, None);
    assert_eq!(verified.balance.credits, None);
    assert!(matches!(
        verified.balance.index_derivation,
        TotalsIndexDerivation::Signed { .. }
    ));
    assert!(matches!(
        verified.balance.day_over,
        DayOverStatus::Over { .. }
    ));

    // 6. Confidentiality byte scan: ZERO out-of-scope account codes, amounts,
    //    document bytes/digests, or access-log records appear anywhere in the bundle!
    let forbidden_slices: Vec<(&str, Vec<u8>)> = vec![
        ("other account code 6000", b"6000".to_vec()),
        ("other account code 7000", b"7000".to_vec()),
        ("rent amount LE i128", 777_777i128.to_le_bytes().to_vec()),
        (
            "utilities amount LE i128",
            888_888i128.to_le_bytes().to_vec(),
        ),
        ("rent entry key", b"SECRET_RENT_777".to_vec()),
        ("util entry key", b"SECRET_UTIL_888".to_vec()),
        ("secret document text", b"CONFIDENTIAL_MERGER".to_vec()),
        ("secret document oid", secret_doc.document_oid.0.to_vec()),
        ("secret document commit", secret_doc.doc_commit.to_vec()),
        (
            "access event command",
            b"CONFIDENTIAL_EXAMINER_AUDIT_QUERY".to_vec(),
        ),
    ];
    for (label, needle) in forbidden_slices {
        assert!(
            !bundle_bytes
                .windows(needle.len())
                .any(|w| w == needle.as_slice()),
            "totals-only bundle leaked out-of-scope {label}!"
        );
    }
}
