//! Retained certificate immutability, registry-closure replay, and migration-activation status tests.

use super::*;

#[test]
fn restored_certificate_bytes_do_not_hide_a_later_record_version() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    use crate::{ReportCertificate, TrialBalanceSelection};
    use fa_model::symbols::{property, relation};
    use fgdb_types::CanonicalScalar;

    let (mut book, _, day, _) = certified_fixture();
    let certified = book
        .certify_trial_balance(&producer, TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    let certificate = certified.certificate;
    let retained = book
        .retain_certificate(VId(1), &producer, &certificate)
        .unwrap()
        .unwrap();
    let vid = crate::certificate_store::certificate_vid(book.context().book_id, &retained.digest);
    let original = with_store!(&book.store, core => core.db.vertex(vid))
        .unwrap()
        .unwrap();
    let purposes = book.purposes();
    let mut damage = fgdb::WriteBatch::new(relation::DERIVED_FROM);
    damage.set_vertex_property(
        vid,
        property::FA_DIGEST,
        Some(CanonicalScalar::bytes(vec![0x71; 32]).unwrap()),
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&purposes.commit(), damage)))
            .unwrap();
    let mut restore = fgdb::WriteBatch::new(relation::DERIVED_FROM);
    restore.set_vertex_property(
        vid,
        property::FA_DIGEST,
        Some(
            fa_journal::rows::prop(&original, property::FA_DIGEST)
                .unwrap()
                .clone(),
        ),
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&purposes.commit(), restore)))
            .unwrap();

    let current = with_store!(&book.store, core => core.db.vertex(vid))
        .unwrap()
        .unwrap();
    assert_eq!(
        current.props, original.props,
        "all exact bytes were restored"
    );
    assert_eq!(current.labels, original.labels);
    assert!(current.created_at > retained.recorded_at);
    let same_version = with_store!(&book.store, core => core.db.vertex_at(vid, current.created_at))
        .unwrap()
        .unwrap();
    assert_eq!(
        same_version, current,
        "comparing only the claimed creating snapshot cannot detect the rewrite"
    );
    let before_refusal = book.head().unwrap();
    let refusal = book
        .read_certificate(&producer, &retained.digest)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
    assert!(refusal.message.contains("existed before"), "{refusal}");
    let refusal = book
        .retain_certificate(VId(1), &producer, &certificate)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
    assert_eq!(
        book.head().unwrap(),
        before_refusal,
        "no silent repair or re-retention"
    );

    let historical = with_store!(&book.store, core => core.db.vertex_at(vid, retained.recorded_at))
        .unwrap()
        .unwrap();
    let original_bytes =
        fa_journal::rows::bytes(&historical, property::FA_PAYLOAD, "historical certificate")
            .unwrap();
    assert_eq!(
        ReportCertificate::decode(&original_bytes).unwrap(),
        certificate
    );
    assert_eq!(
        book.replay_trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &certificate,
        )
        .unwrap()
        .unwrap(),
        certified.report,
        "the original report and certificate remain readable in history"
    );
    assert_eq!(book.head().unwrap(), before_refusal);
}

#[test]
fn retained_certificate_rewrites_and_retirements_are_refused_without_repairing_history() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    use crate::TrialBalanceSelection;
    use fa_model::symbols::{label, property, relation};
    use fgdb_types::CanonicalScalar;

    for mutation in 0..5 {
        let (mut book, _, day, _) = certified_fixture();
        let certificate = book
            .certify_trial_balance(&producer, TrialBalanceSelection::AsOf(day), None)
            .unwrap()
            .unwrap()
            .certificate;
        let retained = book
            .retain_certificate(VId(1), &producer, &certificate)
            .unwrap()
            .unwrap();
        let vid =
            crate::certificate_store::certificate_vid(book.context().book_id, &retained.digest);
        let mut change = fgdb::WriteBatch::new(relation::HAS_LEG);
        match mutation {
            0 => change.set_vertex_property(
                vid,
                property::FA_PAYLOAD,
                Some(CanonicalScalar::bytes(b"rewritten certificate".to_vec()).unwrap()),
            ),
            1 => change.set_vertex_property(
                vid,
                property::FA_DIGEST,
                Some(CanonicalScalar::bytes(vec![0x71; 32]).unwrap()),
            ),
            2 => change.set_vertex_property(
                vid,
                property::BOOK_ID,
                Some(CanonicalScalar::bytes(vec![0x72; 16]).unwrap()),
            ),
            3 => change.set_vertex_label(vid, label::CERTIFICATE, false),
            _ => change.delete_vertex(vid),
        };
        let purposes = book.purposes();
        with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&purposes.commit(), change)))
                .unwrap();
        let after_tamper = book.head().unwrap();
        let refusal = book
            .read_certificate(&producer, &retained.digest)
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
        let refusal = book
            .retain_certificate(VId(1), &producer, &certificate)
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
        assert_eq!(book.head().unwrap(), after_tamper);
        let original =
            with_store!(&book.store, core => core.db.vertex_at(vid, retained.recorded_at))
                .unwrap()
                .unwrap();
        assert_eq!(
            fa_journal::rows::bytes(&original, property::FA_PAYLOAD, "retained certificate")
                .unwrap(),
            certificate.canonical_bytes().unwrap()
        );
    }
}

#[test]
fn retained_certificate_cannot_be_rebound_from_an_earlier_unrelated_record() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    use crate::TrialBalanceSelection;
    use fa_model::symbols::{label, property, relation};
    use fgdb_types::CanonicalScalar;

    let (mut book, _, day, _) = certified_fixture();
    let certificate = book
        .certify_trial_balance(&producer, TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap()
        .certificate;
    let vid =
        crate::certificate_store::certificate_vid(book.context().book_id, &certificate.digest);
    let mut properties = vec![
        (
            property::FA_PAYLOAD,
            CanonicalScalar::bytes(b"unrelated original payload".to_vec()).unwrap(),
        ),
        (
            property::FA_DIGEST,
            CanonicalScalar::bytes(certificate.digest.to_vec()).unwrap(),
        ),
        (
            property::BOOK_ID,
            CanonicalScalar::bytes(book.context().book_id.0.to_vec()).unwrap(),
        ),
    ];
    properties.sort_by_key(|(key, _)| key.0);
    let purposes = book.purposes();
    let mut create = fgdb::WriteBatch::new(relation::DERIVED_FROM);
    create.create_vertex(vid, vec![label::CERTIFICATE], properties);
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&purposes.commit(), create)))
            .unwrap();
    let mut replace = fgdb::WriteBatch::new(relation::DERIVED_FROM);
    replace.set_vertex_property(
        vid,
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(certificate.canonical_bytes().unwrap()).unwrap()),
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&purposes.commit(), replace)))
            .unwrap();
    let after_rebind = book.head().unwrap();
    let refusal = book
        .read_certificate(&producer, &certificate.digest)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
    let refusal = book
        .retain_certificate(VId(1), &producer, &certificate)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
    assert_eq!(book.head().unwrap(), after_rebind);
}

#[test]
fn certificate_binds_selectors_registry_native_inputs_and_exact_amounts() {
    use crate::{ReportCertificate, TrialBalanceSelection};
    let (book, _, day, _) = certified_fixture();
    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
    let certified = book
        .certify_trial_balance(&read_cap, TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    let original = certified.certificate;
    let activity = book
        .certify_trial_balance(
            &read_cap,
            TrialBalanceSelection::Activity(vec!["FY2026-P03".into()]),
            None,
        )
        .unwrap()
        .unwrap();
    assert_ne!(activity.certificate.digest, original.digest);
    assert!(activity.report.activity);
    assert_eq!(
        book.replay_trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &activity.certificate,
        )
        .unwrap()
        .unwrap(),
        activity.report
    );
    for tamper in 0..8 {
        let mut altered = original.clone();
        match tamper {
            0 => altered.known_at = CommitSeq(altered.known_at.0 + 1),
            1 => altered.selection = TrialBalanceSelection::AsOf(DateDay(day.0 - 1)).into(),
            2 => altered.registry_digest[0] ^= 1,
            3 => altered.inputs[0].result_digest.0[0] ^= 1,
            4 => {
                altered.inputs.pop();
            }
            5 => altered.output[0] ^= 1,
            6 => altered.output_digest[0] ^= 1,
            _ => altered.journal_leaves += 1,
        }
        let refusal = book
            .replay_trial_balance(&Capability::embedded(VId(1), &["read"]).unwrap(), &altered)
            .unwrap()
            .unwrap_err();
        assert_eq!(
            refusal.code,
            crate::certificate::code::CERTIFICATE_INVALID,
            "tamper {tamper}"
        );
        assert_eq!(refusal.exit, fa_journal::exit::VERIFICATION);
        assert!(ReportCertificate::decode(&altered.canonical_bytes().unwrap()).is_err());
    }
    let wire = original.canonical_bytes().unwrap();
    for length in [0, 1, 23, 24, wire.len() / 2, wire.len() - 1] {
        assert!(
            ReportCertificate::decode(&wire[..length]).is_err(),
            "truncation {length}"
        );
    }
    let mut trailing = wire.clone();
    trailing.push(0);
    assert!(ReportCertificate::decode(&trailing).is_err());
    // Changing one exact amount by a single minor unit changes the output
    // commitment; display precision or a float tolerance cannot mask it.
    let mut changed_report = certified.report;
    changed_report.rows[0].debits += 1;
    assert_ne!(changed_report.canonical_bytes().unwrap(), original.output);
}

/// Body for pinned `book::tests::replay_takes_the_retained_raw_text_closure_and_names_an_unavailable_one`.
pub(super) fn run_replay_takes_the_retained_raw_text_closure_and_names_an_unavailable_one() {
    use crate::{ReportSelection, TrialBalanceSelection};
    let hex = |bytes: &[u8; 32]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let (book, _, day, _) = certified_fixture();
    let cash = account_vid(book.context().book_id, "1000");
    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
    let trial = book
        .certify_trial_balance(&read_cap, TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    let open_items = book
        .certify_report(
            &read_cap,
            ReportSelection::OpenItems { account: None },
            None,
        )
        .unwrap()
        .unwrap();
    let explain = book
        .certify_report(
            &read_cap,
            ReportSelection::ExplainBalance {
                account: cash,
                period: "FY2026-P03".into(),
            },
            None,
        )
        .unwrap()
        .unwrap();
    // Trial balances and open items bind the same 4 read registries; only
    // balance explanations also bind reason_codes.
    assert_eq!(
        trial.certificate.registry_digest,
        open_items.certificate.registry_digest
    );
    assert_ne!(
        trial.certificate.registry_digest,
        explain.certificate.registry_digest
    );

    for closure in [
        trial.certificate.legacy_registry_closure(),
        trial.certificate.legacy_v2_registry_closure(),
    ] {
        let legacy = trial.certificate.resealed_under(closure);
        assert_ne!(legacy.registry_digest, trial.certificate.registry_digest);
        assert_eq!(
            book.replay_trial_balance(&Capability::embedded(VId(1), &["read"]).unwrap(), &legacy)
                .unwrap()
                .unwrap(),
            trial.report
        );
    }
    for (certified, closure) in [
        (
            &open_items,
            open_items.certificate.legacy_registry_closure(),
        ),
        (
            &open_items,
            open_items.certificate.legacy_v2_registry_closure(),
        ),
        (&explain, explain.certificate.legacy_registry_closure()),
        (&explain, explain.certificate.legacy_v2_registry_closure()),
    ] {
        let legacy = certified.certificate.resealed_under(closure);
        assert_ne!(
            legacy.registry_digest,
            certified.certificate.registry_digest
        );
        assert_eq!(
            book.replay_report(&read_cap, &legacy).unwrap().unwrap(),
            certified.report
        );
    }

    for (certificate, registries) in [
        (&trial.certificate, "units, foundations is"),
        (&open_items.certificate, "units, foundations is"),
        (&explain.certificate, "foundations, reason_codes is"),
    ] {
        let foreign = certificate.resealed_under([7; 32]);
        let refusal = book
            .replay_report(&read_cap, &foreign)
            .unwrap()
            .unwrap_err();
        assert_eq!(
            refusal.code,
            crate::certificate::code::CERTIFICATE_REGISTRY_UNAVAILABLE
        );
        assert_eq!(refusal.exit, fa_journal::exit::ENVIRONMENT);
        assert!(refusal.message.contains(&"07".repeat(32)), "{refusal:?}");
        assert!(
            refusal.message.contains(&hex(&certificate.registry_digest)),
            "{refusal:?}"
        );
        assert!(refusal.message.contains("account_types"), "{refusal:?}");
        assert!(refusal.message.contains(registries), "{refusal:?}");
    }
}

#[test]
fn certificate_replay_detects_rewrites_and_retirements_after_its_snapshot() {
    use crate::TrialBalanceSelection;
    use fa_model::symbols::{property, relation};
    for retire in [false, true] {
        let (mut book, _, day, target) = certified_fixture();
        let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
        let certificate = book
            .certify_trial_balance(&read_cap, TrialBalanceSelection::AsOf(day), None)
            .unwrap()
            .unwrap()
            .certificate;
        let contexts = book.purposes();
        let mut change = fgdb::WriteBatch::new(relation::HAS_LEG);
        if retire {
            change.delete_vertex(target);
        } else {
            change.set_vertex_property(
                target,
                property::FA_PAYLOAD,
                Some(fgdb_types::CanonicalScalar::bytes(b"rewritten".to_vec()).unwrap()),
            );
        }
        with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&contexts.commit(), change))).unwrap();
        // The historical snapshot remains readable, which is why checking
        // only its accumulator would overlook this later journal rewrite.
        let old_row =
            with_store!(&book.store, core => core.db.vertex_at(target, certificate.known_at))
                .unwrap()
                .unwrap();
        let old = Entry::decode(
            &fa_journal::rows::bytes(&old_row, property::FA_PAYLOAD, "entry.payload").unwrap(),
        )
        .unwrap();
        assert_eq!(old.proposal.effective_date, day);
        let refusal = book
            .replay_trial_balance(
                &Capability::embedded(VId(1), &["read"]).unwrap(),
                &certificate,
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
        assert_eq!(refusal.exit, fa_journal::exit::VERIFICATION);
        assert!(
            book.certificate_status(
                &Capability::embedded(VId(1), &["read"]).unwrap(),
                &certificate,
            )
            .unwrap()
            .is_err()
        );
    }
}

pub(super) fn certificate_migration_fixture(
    full_detail: bool,
) -> (
    Book,
    fa_money::UnitId,
    fa_model::EvidenceRef,
    fa_journal::RunBody,
) {
    let (mut spec, usd) = spec(Id128([0xc2; 16]));
    spec.opening_date = Some(DateDay::from_ymd(2026, 2, 1).unwrap());
    let mut book = Book::create_memory(
        BookKeys::for_development(0xc2),
        spec,
        Entropy::deterministic(194),
    )
    .unwrap();
    let day = DateDay::from_ymd(2026, 1, 1).unwrap();
    book.install_chart(
        &chart(usd),
        VId(1),
        day,
        b"migration-chart",
        &fa_journal::Capability::embedded(VId(1), &["schema_change"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    book.create_periods(
        2025,
        VId(1),
        &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    book.create_periods(
        2026,
        VId(1),
        &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    let document = fa_journal::Document {
        book_id: book.context().book_id,
        kind: 18,
        mime: "text/csv".into(),
        grade: 3,
        retrieved_by: VId(1),
        bytes: b"account,USD debit balance\n1000,1000\n6000,-1000\n".to_vec(),
    };
    book.add_document(&document).unwrap().unwrap();
    let lines = vec![
        fa_journal::TrialBalanceLine {
            account_code: "1000".into(),
            unit: usd,
            mantissa: 1_000,
        },
        fa_journal::TrialBalanceLine {
            account_code: "6000".into(),
            unit: usd,
            mantissa: -1_000,
        },
    ];
    let body = fa_journal::RunBody {
        book_id: book.context().book_id,
        run_key: "certified-migration".into(),
        source_system: "certificate-legacy".into(),
        mode: if full_detail {
            fa_journal::RunMode::FullDetail
        } else {
            fa_journal::RunMode::OpeningOnly
        },
        trial_balance: document.oid(),
        opening_date: day,
        periods: if full_detail {
            ["FY2025-P12", "FY2026-P01"]
                .into_iter()
                .map(|period| fa_journal::PeriodBalance {
                    period_code: period.into(),
                    trial_balance: document.oid(),
                    lines: lines.clone(),
                })
                .collect()
        } else {
            Vec::new()
        },
        lines,
        detail_base: Vec::new(),
        sole_opening_source: false,
    };
    (book, usd, document.evidence_ref(1), body)
}

pub(super) fn certificate_open_run(
    book: &mut Book,
    evidence: fa_model::EvidenceRef,
    body: &fa_journal::RunBody,
) -> VId {
    let proposal = fa_journal::migration::open_proposal(
        book.context(),
        VId(1),
        body,
        vec![evidence],
        b"certificate-open-run",
        book.seal_text("import legacy balances").unwrap(),
    )
    .unwrap();
    book.open_migration_run(
        body,
        fa_journal::RunControlRequest {
            proposal,
            capability: Capability::embedded(VId(1), &["post", "migrate"]).unwrap(),
            approvals: Vec::new(),
        },
    )
    .unwrap()
    .unwrap()
    .run
}

fn certificate_approvals(book: &mut Book, proposal: &EntryPayload) -> Vec<fa_model::ApprovalRef> {
    let digest = proposal.proposal_digest().unwrap();
    [VId(2), VId(3)]
        .into_iter()
        .map(|principal| {
            book.approve(
                Capability::embedded(principal, &["approve"]).unwrap(),
                digest,
            )
            .unwrap()
            .unwrap()
            .approval()
        })
        .collect()
}

pub(super) fn certificate_stage_chunk(
    book: &mut Book,
    evidence: fa_model::EvidenceRef,
    body: &fa_journal::RunBody,
    period: &str,
    day: DateDay,
) -> VId {
    let usd = body.lines[0].unit;
    let legs = vec![
        LegPayload::simple(
            Side::Debit,
            account_vid(body.book_id, "1000"),
            Amount::new(usd, 1_000),
        ),
        LegPayload::simple(
            Side::Credit,
            account_vid(body.book_id, "6000"),
            Amount::new(usd, 1_000),
        ),
    ];
    let proposal = EntryPayload {
        schema_minor: 0,
        book_id: body.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::MIGRATION,
        effective_date: day,
        document_date: None,
        description: book.seal_text("legacy chunk").unwrap(),
        effective_period: Some(fa_model::PeriodRef {
            calendar: book.context().calendar.id.clone(),
            code: period.into(),
        }),
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: period.as_bytes().to_vec(),
        origin: EntryOrigin::Migration {
            run_ref: body.vid(),
            source_system: body.source_system.clone(),
            source_id: book.seal_text(period).unwrap(),
            source_recorded_at_ns: None,
            source_entered_by: None,
            source_approved_by: None,
            batch_oid: body.trial_balance,
        },
        principal_ref: VId(1),
        session_ref: None,
        evidence: vec![evidence],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let approvals = certificate_approvals(book, &proposal);
    book.post(PostRequest {
        proposal,
        approvals,
        plan_certificate: None,
        capability: Capability::embedded(VId(1), &["post", "migrate"]).unwrap(),
    })
    .unwrap()
    .unwrap()
    .entry_ref()
    .vid
}

pub(super) fn certificate_transition_run(book: &mut Book, run: VId, kind: u8) -> VId {
    let mig_cap = Capability::embedded(VId(1), &["read", "migrate"]).unwrap();
    let proposal = book
        .plan_migration_transition(
            &mig_cap,
            run,
            kind,
            VId(1),
            b"certificate-transition-run",
            book.seal_text("legacy run outcome").unwrap(),
        )
        .unwrap()
        .unwrap();
    let approvals = if kind == fa_journal::migration::kind::FINALIZE {
        certificate_approvals(book, &proposal)
    } else {
        Vec::new()
    };
    book.transition_migration_run(fa_journal::RunControlRequest {
        proposal,
        capability: Capability::embedded(VId(1), &["post", "migrate"]).unwrap(),
        approvals,
    })
    .unwrap()
    .unwrap()
    .control_entry
}

#[test]
fn certificate_status_tracks_migration_activation_not_staging_or_abandonment() {
    use crate::{CertificateStatus, TrialBalanceSelection};
    use fa_journal::migration::kind;
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    for outcome in [kind::ABANDON, kind::FINALIZE] {
        let (mut book, usd, evidence, body) = certificate_migration_fixture(false);
        let selection = TrialBalanceSelection::AsOf(body.opening_date);
        let before_run = book
            .certify_trial_balance(&reader, selection.clone(), None)
            .unwrap()
            .unwrap();
        let run = certificate_open_run(&mut book, evidence, &body);
        assert!(matches!(
            book.certificate_status(&reader, &before_run.certificate)
                .unwrap()
                .unwrap(),
            CertificateStatus::Current { .. }
        ));
        let chunk =
            certificate_stage_chunk(&mut book, evidence, &body, "FY2026-OPEN", body.opening_date);
        assert!(
            matches!(
                book.certificate_status(&reader, &before_run.certificate)
                    .unwrap()
                    .unwrap(),
                CertificateStatus::Current { .. }
            ),
            "staging is invisible until the run finalizes"
        );
        let staged = book
            .certify_trial_balance(&reader, selection, None)
            .unwrap()
            .unwrap();
        assert!(staged.report.rows.is_empty());
        let control = certificate_transition_run(&mut book, run, outcome);
        let current = book
            .balance_as_of(&reader, body.opening_date, None)
            .unwrap()
            .unwrap();
        if outcome == kind::FINALIZE {
            assert_eq!(current.unit_totals[&usd.0], (1_000, 1_000));
            assert!(matches!(
                book.certificate_status(&reader, &before_run.certificate)
                    .unwrap()
                    .unwrap(),
                CertificateStatus::SupersededBy { later_entries, .. }
                    if later_entries == vec![chunk, control]
            ));
            assert!(
                matches!(
                    book.certificate_status(&reader, &staged.certificate)
                        .unwrap()
                        .unwrap(),
                    CertificateStatus::SupersededBy { later_entries, .. }
                        if later_entries == vec![control]
                ),
                "a finalize activates chunks recorded before certification too"
            );
        } else {
            assert!(current.rows.is_empty());
            for certified in [&before_run, &staged] {
                assert!(
                    matches!(
                        book.certificate_status(&reader, &certified.certificate)
                            .unwrap()
                            .unwrap(),
                        CertificateStatus::Current { .. }
                    ),
                    "abandoned chunks never contribute"
                );
            }
        }
        for certified in [&before_run, &staged] {
            assert_eq!(
                book.replay_trial_balance(
                    &Capability::embedded(VId(1), &["read"]).unwrap(),
                    &certified.certificate,
                )
                .unwrap()
                .unwrap(),
                certified.report,
                "the original known-at remains reproducible across lifecycle changes"
            );
        }
    }
}

#[test]
fn retained_roll_forward_status_tracks_migration_activation_without_writing() {
    use crate::{CertificateStatus, ReportArtifact, ReportArtifactExpectation, RollForwardRequest};
    use fa_journal::migration::kind;
    let capability = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    for outcome in [kind::ABANDON, kind::FINALIZE] {
        let (mut book, usd, evidence, body) = certificate_migration_fixture(false);
        let certify = |book: &Book| {
            let request = RollForwardRequest {
                accounts: vec![account_vid(body.book_id, "1000")],
                units: vec![usd.0],
                label: "Opening migration cash".into(),
                effective_from: body.opening_date,
                effective_through: body.opening_date,
                known_at: Some(book.head().unwrap()),
            };
            let certified = book
                .certify_roll_forward(VId(1), &capability, &request)
                .unwrap()
                .unwrap();
            ReportArtifact::try_from(&certified.certificate).unwrap()
        };
        let status = |book: &Book, artifact: &ReportArtifact| {
            book.report_artifact_status(
                VId(1),
                &capability,
                &artifact.canonical_bytes().unwrap(),
                Some(artifact.digest()),
                ReportArtifactExpectation::AsSupplied,
            )
            .unwrap()
            .unwrap()
        };
        let before_run = certify(&book);
        let run = certificate_open_run(&mut book, evidence, &body);
        let chunk =
            certificate_stage_chunk(&mut book, evidence, &body, "FY2026-OPEN", body.opening_date);
        let staged = certify(&book);
        for artifact in [&before_run, &staged] {
            assert_eq!(
                status(&book, artifact),
                CertificateStatus::Current {
                    checked_at: book.head().unwrap()
                },
                "a staged migration changes no selected posted cash"
            );
        }
        let control = certificate_transition_run(&mut book, run, outcome);
        let head = book.head().unwrap();
        for (artifact, causes) in [
            (&before_run, vec![chunk, control]),
            (&staged, vec![control]),
        ] {
            assert_eq!(
                status(&book, artifact),
                if outcome == kind::FINALIZE {
                    CertificateStatus::SupersededBy {
                        checked_at: head,
                        later_entries: causes,
                        cases: Vec::new(),
                    }
                } else {
                    CertificateStatus::Current { checked_at: head }
                },
                "only finalization makes the staged entries contribute"
            );
            book.replay_report_artifact(
                VId(1),
                &capability,
                &artifact.canonical_bytes().unwrap(),
                Some(artifact.digest()),
            )
            .unwrap()
            .unwrap();
        }
        assert_eq!(
            book.head().unwrap(),
            head,
            "status and replay are read-only"
        );
    }
}

#[test]
fn retained_summary_status_tracks_migration_activation_without_rewriting_history() {
    use crate::{
        CertificateStatus, ReportArtifact, ReportArtifactExpectation, SummaryRequest, SummaryScope,
        TrialBalanceSelection,
    };
    use fa_journal::migration::kind;
    let capability = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    for outcome in [kind::ABANDON, kind::FINALIZE] {
        let (mut book, _usd, evidence, body) = certificate_migration_fixture(false);
        let certify = |book: &Book| {
            let certified = book
                .certify_summary_trial_balance(
                    VId(1),
                    &capability,
                    &SummaryRequest {
                        selection: TrialBalanceSelection::AsOf(body.opening_date),
                        scope: SummaryScope::AllRoots,
                        known_at: Some(book.head().unwrap()),
                    },
                )
                .unwrap()
                .unwrap();
            ReportArtifact::try_from(&certified.certificate).unwrap()
        };
        let status = |book: &Book, artifact: &ReportArtifact| {
            book.report_artifact_status(
                VId(1),
                &capability,
                &artifact.canonical_bytes().unwrap(),
                Some(artifact.digest()),
                ReportArtifactExpectation::AsSupplied,
            )
            .unwrap()
            .unwrap()
        };
        let before_run = certify(&book);
        let run = certificate_open_run(&mut book, evidence, &body);
        let chunk =
            certificate_stage_chunk(&mut book, evidence, &body, "FY2026-OPEN", body.opening_date);
        let staged = certify(&book);
        for artifact in [&before_run, &staged] {
            assert_eq!(
                status(&book, artifact),
                CertificateStatus::Current {
                    checked_at: book.head().unwrap()
                },
                "staged migration entries do not contribute to the summary source"
            );
        }
        let control = certificate_transition_run(&mut book, run, outcome);
        let head = book.head().unwrap();
        for (artifact, causes) in [
            (&before_run, vec![chunk, control]),
            (&staged, vec![control]),
        ] {
            assert_eq!(
                status(&book, artifact),
                if outcome == kind::FINALIZE {
                    CertificateStatus::SupersededBy {
                        checked_at: head,
                        later_entries: causes,
                        cases: Vec::new(),
                    }
                } else {
                    CertificateStatus::Current { checked_at: head }
                },
                "finalization activates older staged entries; abandonment never does"
            );
            let replayed = book
                .replay_report_artifact(
                    VId(1),
                    &capability,
                    &artifact.canonical_bytes().unwrap(),
                    Some(artifact.digest()),
                )
                .unwrap()
                .unwrap();
            assert_eq!(replayed.output, artifact.output());
        }
        assert_eq!(
            book.head().unwrap(),
            head,
            "status and replay never publish"
        );
    }
}

#[test]
fn retained_aging_status_tracks_migration_activation_without_rewriting_history() {
    use crate::{
        AgingBuckets, AgingRequest, CertificateStatus, ReportArtifact, ReportArtifactExpectation,
    };
    use fa_journal::migration::kind;
    let capability = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    for outcome in [kind::ABANDON, kind::FINALIZE] {
        let (mut book, _usd, evidence, body) = certificate_migration_fixture(false);
        let certify = |book: &Book| {
            let certified = book
                .certify_effective_date_aging(
                    VId(1),
                    &capability,
                    &AgingRequest {
                        account: Some(account_vid(body.book_id, "1000")),
                        effective_through: body.opening_date,
                        known_at: Some(book.head().unwrap()),
                        buckets: AgingBuckets::new(vec![30]).unwrap(),
                    },
                )
                .unwrap()
                .unwrap();
            let artifact = ReportArtifact::try_from(&certified.certificate).unwrap();
            (certified, artifact)
        };
        let status = |book: &Book, artifact: &ReportArtifact| {
            book.report_artifact_status(
                VId(1),
                &capability,
                &artifact.canonical_bytes().unwrap(),
                Some(artifact.digest()),
                ReportArtifactExpectation::AsSupplied,
            )
            .unwrap()
            .unwrap()
        };
        let (before_report, before_run) = certify(&book);
        let run = certificate_open_run(&mut book, evidence, &body);
        let chunk =
            certificate_stage_chunk(&mut book, evidence, &body, "FY2026-OPEN", body.opening_date);
        let (staged_report, staged) = certify(&book);
        for artifact in [&before_run, &staged] {
            assert_eq!(
                status(&book, artifact),
                CertificateStatus::Current {
                    checked_at: book.head().unwrap()
                },
                "unfinalized migration entries cannot supersede an aging"
            );
        }
        let control = certificate_transition_run(&mut book, run, outcome);
        let head = book.head().unwrap();
        for (certified, artifact, causes) in [
            (&before_report, &before_run, vec![chunk, control]),
            (&staged_report, &staged, vec![control]),
        ] {
            assert_eq!(
                status(&book, artifact),
                if outcome == kind::FINALIZE {
                    CertificateStatus::SupersededBy {
                        checked_at: head,
                        later_entries: causes,
                        cases: Vec::new(),
                    }
                } else {
                    CertificateStatus::Current { checked_at: head }
                },
                "finalization activates even chunks that predate the certificate; abandonment never does"
            );
            assert_eq!(
                book.replay_effective_date_aging(VId(1), &capability, &certified.certificate)
                    .unwrap()
                    .unwrap(),
                certified.report,
                "the historical aging remains reproducible after activation or abandonment"
            );
        }
        assert_eq!(
            book.head().unwrap(),
            head,
            "status and replay are read-only"
        );
    }
}

#[test]
fn certificate_status_excludes_full_detail_summarized_by_opening_balances() {
    use crate::{CertificateStatus, TrialBalanceSelection};
    let (mut book, usd, evidence, body) = certificate_migration_fixture(true);
    let prior_day = DateDay::from_ymd(2025, 12, 31).unwrap();
    let selections = [
        TrialBalanceSelection::AsOf(prior_day),
        TrialBalanceSelection::Activity(vec!["FY2025-P12".into()]),
    ];
    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
    let mut excluded = Vec::new();
    for selection in &selections {
        excluded.push(
            book.certify_trial_balance(&read_cap, selection.clone(), None)
                .unwrap()
                .unwrap(),
        );
    }
    let run = certificate_open_run(&mut book, evidence, &body);
    certificate_stage_chunk(&mut book, evidence, &body, "FY2026-OPEN", body.opening_date);
    certificate_stage_chunk(&mut book, evidence, &body, "FY2025-P12", prior_day);
    for selection in &selections {
        excluded.push(
            book.certify_trial_balance(&read_cap, selection.clone(), None)
                .unwrap()
                .unwrap(),
        );
    }
    let opening = book
        .certify_trial_balance(
            &read_cap,
            TrialBalanceSelection::Activity(vec!["FY2026-OPEN".into()]),
            None,
        )
        .unwrap()
        .unwrap();
    let control = certificate_transition_run(&mut book, run, fa_journal::migration::kind::FINALIZE);
    for certified in &excluded {
        assert!(certified.report.rows.is_empty());
        assert!(
            matches!(
                book.certificate_status(&read_cap, &certified.certificate)
                    .unwrap()
                    .unwrap(),
                CertificateStatus::Current { .. }
            ),
            "FullDetail before the run's opening date stays excluded after finalization"
        );
        assert_eq!(
            book.replay_trial_balance(&read_cap, &certified.certificate)
                .unwrap()
                .unwrap(),
            certified.report
        );
    }
    assert!(
        book.balance_as_of(&read_cap, prior_day, None)
            .unwrap()
            .unwrap()
            .rows
            .is_empty()
    );
    assert!(
        book.period_activity(&read_cap, &["FY2025-P12".into()], None)
            .unwrap()
            .unwrap()
            .rows
            .is_empty()
    );
    assert_eq!(
        book.period_activity(&read_cap, &["FY2026-OPEN".into()], None)
            .unwrap()
            .unwrap()
            .unit_totals[&usd.0],
        (1_000, 1_000)
    );
    assert!(matches!(
        book.certificate_status(&read_cap, &opening.certificate)
            .unwrap()
            .unwrap(),
        CertificateStatus::SupersededBy { later_entries, .. } if later_entries == vec![control]
    ));
}

#[test]
fn certificate_status_ignores_period_controls_but_tracks_later_reservation_releases() {
    use crate::{CertificateStatus, TrialBalanceSelection};
    let (mut book, usd, day, rent) = certified_fixture();
    let read = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    let request = crate::RollForwardRequest {
        accounts: vec![account_vid(book.context().book_id, "1000")],
        units: vec![usd.0],
        label: "Posted cash excludes reservations".into(),
        effective_from: day,
        effective_through: day,
        known_at: Some(book.head().unwrap()),
    };
    let certified_cash = book
        .certify_roll_forward(VId(1), &read, &request)
        .unwrap()
        .unwrap();
    let cash = crate::ReportArtifact::try_from(&certified_cash.certificate).unwrap();
    let assert_cash_current = |book: &Book| {
        assert_eq!(
            book.report_artifact_status(
                VId(1),
                &read,
                &cash.canonical_bytes().unwrap(),
                Some(cash.digest()),
                crate::ReportArtifactExpectation::AsSupplied,
            )
            .unwrap()
            .unwrap(),
            CertificateStatus::Current {
                checked_at: book.head().unwrap()
            },
            "reservation changes do not alter posted roll-forward contributions"
        );
    };
    let mut pending = book
        .read_entry(&read, rent)
        .unwrap()
        .unwrap()
        .unwrap()
        .0
        .proposal;
    pending.class = EntryClass::PENDING;
    pending.idempotency_key = b"certified-pending".to_vec();
    pending.pending = Some(fa_model::Pending {
        timeout_ns: None,
        resolution_of: None,
        disposition: None,
    });
    let target = book
        .post(PostRequest {
            proposal: pending.clone(),
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(VId(1), &["post"]).unwrap(),
        })
        .unwrap()
        .unwrap()
        .entry_ref();
    assert_cash_current(&book);
    let mut certificates = Vec::new();
    for selection in [
        TrialBalanceSelection::AsOf(day),
        TrialBalanceSelection::Activity(vec!["FY2026-P03".into()]),
    ] {
        let certified = book
            .certify_trial_balance(&read, selection, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            certified.report.pending_unit_totals[&usd.0],
            (150_000, 150_000)
        );
        certificates.push(certified);
    }
    book.transition_period(
        "FY2026-P03",
        PeriodTransition::SoftClose,
        VId(1),
        1,
        b"certified-soft-close",
        &Capability::embedded(VId(1), &["close"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    for certified in &certificates {
        assert!(
            matches!(
                book.certificate_status(&read, &certified.certificate)
                    .unwrap()
                    .unwrap(),
                CertificateStatus::Current { .. }
            ),
            "period state alone changes no trial-balance contribution"
        );
    }
    let mut release = pending;
    release.class = EntryClass::RESOLUTION;
    release.effective_date = DateDay::from_ymd(2026, 4, 15).unwrap();
    release.idempotency_key = b"certified-release".to_vec();
    release.legs.clear();
    release.unit_totals.clear();
    release.control = Some(fa_model::ControlPayload::ReservationRelease);
    release.pending = Some(fa_model::Pending {
        timeout_ns: None,
        resolution_of: Some(target),
        disposition: Some(fa_model::Disposition::Voids),
    });
    let resolution = book
        .post(PostRequest {
            proposal: release,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(VId(1), &["post"]).unwrap(),
        })
        .unwrap()
        .unwrap()
        .entry_ref()
        .vid;
    assert_eq!(
        book.balance_as_of(&read, day, None)
            .unwrap()
            .unwrap()
            .pending_unit_totals[&usd.0],
        (0, 0)
    );
    assert_cash_current(&book);
    for certified in certificates {
        assert!(
            matches!(
                book.certificate_status(&read, &certified.certificate)
                    .unwrap()
                    .unwrap(),
                CertificateStatus::SupersededBy { later_entries, .. } if later_entries == vec![resolution]
            ),
            "the zero-leg April resolution releases March's selected reservation"
        );
        assert_eq!(
            book.replay_trial_balance(
                &Capability::embedded(VId(1), &["read"]).unwrap(),
                &certified.certificate,
            )
            .unwrap()
            .unwrap(),
            certified.report
        );
    }
}
