use super::*;

#[test]
fn production_receipts_bind_the_selected_checkpoint_time_evidence() {
    let (mut book, _, _, _) = certified_fixture();
    let principal = VId(1);
    let producer = Capability::embedded(principal, &["produce", "read"]).unwrap();
    let witness = Capability::embedded(principal, &["witness"]).unwrap();
    let first_tick = certificate_tick(&mut book, 1_000, true);
    let certified = book
        .certify_trial_balance(
            &producer,
            crate::TrialBalanceSelection::Periods(vec!["FY2026-P03".into()]),
            None,
        )
        .unwrap()
        .unwrap();
    let first = book.checkpoint(principal, &witness).unwrap().unwrap();
    let prefix = fa_notary::BundleRequest {
        scope: fa_notary::BundleScope::Prefix,
        balances: Vec::new(),
        inline_documents: false,
    };
    let produce = |book: &mut Book, state, expected_time| {
        let at = book.head().unwrap();
        let keys = [book.checkpoint_public_key()];
        let bundle = book
            .produce_bundle(principal, &producer, Some(state), &prefix)
            .unwrap()
            .unwrap()
            .unwrap();
        let verified =
            fa_verify::verify_bundle(&bundle.bundle.bytes, &keys, Some(&bundle.receipt)).unwrap();
        assert!(verified.verified(), "{:#?}", verified.checks);
        let receipt = verified.receipt.unwrap();
        assert_eq!(receipt.produced_at_seq, at.0);
        assert_eq!(receipt.time_evidence_oid, Some(expected_time));
        assert_eq!(
            bundle.checkpoint.checkpoint.body.time_evidence_oid,
            Some(Oid(expected_time))
        );

        let report = book
            .produce_report_bundle(principal, &producer, Some(state), &certified.certificate)
            .unwrap()
            .unwrap()
            .unwrap();
        let verified_report = fa_verify::report::verify_report(
            &report.bundle.bytes,
            &keys,
            None,
            Some(&report.receipt),
        )
        .unwrap();
        let receipt = verified_report.receipt.unwrap();
        assert_eq!(receipt.produced_at_seq, at.0);
        assert_eq!(receipt.time_evidence_oid, Some(expected_time));
        assert_eq!(
            verified_report.checkpoint.time_evidence_oid,
            Some(expected_time)
        );
        (bundle, report)
    };
    let (original, original_report) = produce(
        &mut book,
        first.stored.oid,
        first_tick.entry_ref.entry_digest,
    );

    // Later observations do not rewrite an older prefix's authenticated time.
    // The production sequence advances, while both content bundles remain exact.
    let later_tick = certificate_tick(&mut book, 1_100, false);
    let (historical, historical_report) = produce(
        &mut book,
        first.stored.oid,
        first_tick.entry_ref.entry_digest,
    );
    assert_eq!(historical.bundle, original.bundle);
    assert_eq!(historical_report.bundle, original_report.bundle);
    assert_ne!(historical.receipt, original.receipt);
    assert_ne!(historical_report.receipt, original_report.receipt);

    // A new checkpoint binds the actual latest tick, including its explicit
    // uncorroborated flag. Carrying that digest does not upgrade its evidence.
    let latest = book.checkpoint(principal, &witness).unwrap().unwrap();
    produce(
        &mut book,
        latest.stored.oid,
        later_tick.entry_ref.entry_digest,
    );
}

pub(super) fn run_instant_certificates_keep_their_original_frontier_and_tick_brackets() {
    use crate::{ReportCertificate, TrialBalanceSelection};
    let (mut book, usd, day, _) = certified_fixture();
    let selection = TrialBalanceSelection::Periods(vec!["FY2026-P03".into()]);
    let base = fa_time::UtcInstant::parse("2026-03-15T00:00:00Z")
        .unwrap()
        .unix_ns();
    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
    let refused = book
        .resolve_known_at_instant(&read_cap, base)
        .unwrap()
        .unwrap_err();
    assert_eq!((refused.code, refused.exit), ("FA-REF-151", 3));

    let lower = certificate_tick(&mut book, base + 100, true);
    post_rent(&mut book, usd, VId(1), day, b"inside-first-bucket", 150_000)
        .unwrap()
        .unwrap();
    let frontier = book.head().unwrap();
    let open = book
        .certify_trial_balance_at_instant(&read_cap, selection.clone(), base + 105)
        .unwrap()
        .unwrap();
    let evidence = open.certificate.time_selection.as_ref().unwrap();
    assert_eq!(evidence.resolution.frontier, frontier.0);
    assert_eq!(evidence.resolution.resolved_seq, frontier.0);
    assert_eq!(evidence.lower_entry, lower.tick.entry);
    assert!(evidence.resolution.upper.is_none());
    assert!(evidence.upper_entry.is_none());
    assert_eq!(open.report.unit_totals[&usd.0], (300_000, 300_000));
    assert_eq!(book.head().unwrap(), frontier, "certification is read-only");

    // New commits can extend a still-open bucket. Its earlier certificate
    // must replay the old frontier, even after an upper tick later arrives.
    post_rent(&mut book, usd, VId(1), day, b"extend-open-bucket", 150_000)
        .unwrap()
        .unwrap();
    let before_upper = book.head().unwrap();
    let upper = certificate_tick(&mut book, base + 110, false);
    post_rent(&mut book, usd, VId(1), day, b"after-upper-tick", 150_000)
        .unwrap()
        .unwrap();
    let current = book.head().unwrap();
    let closed = book
        .certify_trial_balance_at_instant(&read_cap, selection.clone(), base + 105)
        .unwrap()
        .unwrap();
    let time = closed.certificate.time_selection.as_ref().unwrap();
    assert_eq!(time.resolution.frontier, current.0);
    assert_eq!(time.resolution.resolved_seq, before_upper.0);
    assert_eq!(time.upper_entry, Some(upper.tick.entry));
    assert_eq!(
        time.resolution.upper.unwrap().recorded_at,
        upper.recorded_at.0
    );
    assert_eq!(time.resolution.precision_grade(), "tick_bucket");
    assert_eq!(
        time.resolution.source_grade(),
        "uncorroborated_daemon_clock"
    );
    let read = Capability::embedded(VId(1), &["read"]).unwrap();
    let scope = book.read_scope(VId(1), &read).unwrap().unwrap();
    let replay = scope
        .resolve_known_at_instant_at(base + 105, Some(frontier))
        .unwrap()
        .unwrap();
    assert_eq!(&replay, evidence, "replay must keep the old open bucket");
    let live = scope
        .resolve_known_at_instant_at(base + 105, None)
        .unwrap()
        .unwrap();
    assert_eq!(&live, time, "a fresh read must see the new upper tick");
    let narrow = read.clone().for_periods(&["FY2026-P03"]).unwrap();
    let restricted = book.read_scope(VId(1), &narrow).unwrap().unwrap();
    assert_eq!(
        restricted
            .resolve_known_at_instant_at(base + 99, Some(frontier))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011",
        "whole-book authority is checked before missing tick evidence"
    );
    assert_eq!(
        scope
            .resolve_known_at_instant_at(base + 105, Some(CommitSeq(current.0 + 1)))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-151"
    );
    assert_eq!(closed.report.unit_totals[&usd.0], (450_000, 450_000));
    assert_eq!(
        book.trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &["FY2026-P03".into()],
        )
        .unwrap()
        .unwrap()
        .unit_totals[&usd.0],
        (600_000, 600_000)
    );

    for saved in [&open, &closed] {
        let encoded = saved.certificate.canonical_bytes().unwrap();
        assert!(encoded.starts_with(crate::certificate::INSTANT_CERTIFICATE_FORMAT));
        let decoded = ReportCertificate::decode(&encoded).unwrap();
        assert_eq!(decoded, saved.certificate);
        assert_eq!(
            book.replay_trial_balance(&Capability::embedded(VId(1), &["read"]).unwrap(), &decoded,)
                .unwrap()
                .unwrap(),
            saved.report
        );
    }
    assert_eq!(book.head().unwrap(), current, "replay appends nothing");
    let exact = book
        .resolve_known_at_instant(&read_cap, base + 110)
        .unwrap()
        .unwrap();
    assert_eq!(exact.lower_entry, upper.tick.entry);
    assert_eq!(exact.resolution.resolved_seq, current.0);
    assert!(exact.upper_entry.is_none());
    let before_first = book
        .resolve_known_at_instant(&read_cap, base + 99)
        .unwrap()
        .unwrap_err();
    assert_eq!((before_first.code, before_first.exit), ("FA-REF-151", 3));

    // A self-consistent rehash cannot substitute a different tick identity.
    let mut forged = closed.certificate.clone();
    forged.time_selection.as_mut().unwrap().lower_entry = VId(0xdead);
    let raw = forged.canonical_bytes().unwrap();
    let mut hasher = fgdb_crypto::Hasher::new();
    hasher.update(crate::certificate::INSTANT_CERTIFICATE_FORMAT);
    hasher.update(&raw[..raw.len() - 32]);
    forged.digest = hasher.finalize().0;
    let decoded = ReportCertificate::decode(&forged.canonical_bytes().unwrap()).unwrap();
    let refusal = book
        .replay_trial_balance(&Capability::embedded(VId(1), &["read"]).unwrap(), &decoded)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));

    let sequence = book
        .certify_trial_balance(&read_cap, selection, Some(frontier))
        .unwrap()
        .unwrap();
    assert!(sequence.certificate.time_selection.is_none());
    assert!(
        sequence
            .certificate
            .canonical_bytes()
            .unwrap()
            .starts_with(crate::certificate::CERTIFICATE_FORMAT)
    );
    assert_eq!(sequence.report, open.report);
}

#[test]
fn instant_certificate_replay_checks_upper_tick_beyond_the_report_prefix() {
    use crate::TrialBalanceSelection;
    use fa_model::symbols::{property, relation};
    for retire in [false, true] {
        let (mut book, _, day, _) = certified_fixture();
        let base = fa_time::UtcInstant::parse("2026-03-15T00:00:00Z")
            .unwrap()
            .unix_ns();
        certificate_tick(&mut book, base + 100, true);
        let upper = certificate_tick(&mut book, base + 110, true);
        let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
        let certificate = book
            .certify_trial_balance_at_instant(
                &read_cap,
                TrialBalanceSelection::AsOf(day),
                base + 105,
            )
            .unwrap()
            .unwrap()
            .certificate;
        let frontier = CommitSeq(
            certificate
                .time_selection
                .as_ref()
                .unwrap()
                .resolution
                .frontier,
        );
        assert!(certificate.known_at < upper.recorded_at);
        assert!(
            book.replay_trial_balance(
                &Capability::embedded(VId(1), &["read"]).unwrap(),
                &certificate,
            )
            .unwrap()
            .is_ok()
        );

        // The upper bracket lies outside the report's native read closure.
        // Its later alteration must still invalidate the time interpretation.
        let contexts = book.purposes();
        let mut change = fgdb::WriteBatch::new(relation::HAS_LEG);
        if retire {
            change.delete_vertex(upper.entry_ref.vid);
        } else {
            change.set_vertex_property(
                upper.entry_ref.vid,
                property::FA_PAYLOAD,
                Some(fgdb_types::CanonicalScalar::bytes(b"rewritten tick".to_vec()).unwrap()),
            );
        }
        with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&contexts.commit(), change))).unwrap();
        let historical =
            with_store!(&book.store, core => core.db.vertex_at(upper.entry_ref.vid, frontier))
                .unwrap()
                .unwrap();
        let old = Entry::decode(
            &fa_journal::rows::bytes(&historical, property::FA_PAYLOAD, "tick.payload").unwrap(),
        )
        .unwrap();
        assert!(matches!(
            old.proposal.control,
            Some(fa_model::ControlPayload::TimeTick { observed_utc_ns, .. })
                if observed_utc_ns == base + 110
        ));
        let head = book.head().unwrap();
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
        assert_eq!(
            book.head().unwrap(),
            head,
            "failed reads never repair or append"
        );
    }
}

#[test]
fn certified_trial_balance_replays_after_later_and_backdated_postings() {
    use crate::{CertificateStatus, ReportCertificate, TrialBalanceSelection};
    let (mut book, usd, day, _) = certified_fixture();
    let before = book.head().unwrap();
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let selection = TrialBalanceSelection::Periods(vec!["FY2026-P03".into()]);
    let certified = book
        .certify_trial_balance(&reader, selection.clone(), None)
        .unwrap()
        .unwrap();
    assert_eq!(
        book.head().unwrap(),
        before,
        "certification must not write to its input book"
    );
    assert_eq!(certified.report.known_at, before);
    assert_eq!(certified.report.unit_totals[&usd.0], (150_000, 150_000));
    assert_eq!(
        certified.certificate.inputs.len(),
        7,
        "metadata is part of the certified closure"
    );
    assert!(
        certified
            .certificate
            .inputs
            .iter()
            .all(|input| input.plan.snapshot_seq == before)
    );
    let serialized = certified.certificate.canonical_bytes().unwrap();
    let certificate = ReportCertificate::decode(&serialized).unwrap();
    assert_eq!(certificate, certified.certificate);
    assert_eq!(
        book.replay_trial_balance(&reader, &certificate)
            .unwrap()
            .unwrap(),
        certified.report
    );
    assert!(matches!(
        book.certificate_status(&reader, &certificate)
            .unwrap()
            .unwrap(),
        CertificateStatus::Current { .. }
    ));
    // Repeated selections normalize to exactly the same artifact at the
    // same sequence, independent of caller spelling/order.
    let duplicate = book
        .certify_trial_balance(
            &reader,
            TrialBalanceSelection::Periods(vec!["FY2026-P03".into(), "FY2026-P03".into()]),
            Some(before),
        )
        .unwrap()
        .unwrap();
    assert_eq!(duplicate.certificate.canonical_bytes().unwrap(), serialized);

    post_rent(
        &mut book,
        usd,
        VId(1),
        DateDay::from_ymd(2026, 4, 15).unwrap(),
        b"later-april",
        150_000,
    )
    .unwrap()
    .unwrap();
    assert!(matches!(
        book.certificate_status(&reader, &certificate)
            .unwrap()
            .unwrap(),
        CertificateStatus::Current { .. }
    ));
    assert_eq!(
        book.replay_trial_balance(&reader, &certificate)
            .unwrap()
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        certificate.output
    );
    let backdated = post_rent(&mut book, usd, VId(1), day, b"backdated-march", 150_000)
        .unwrap()
        .unwrap();
    let superseded = match book
        .certificate_status(&reader, &certificate)
        .unwrap()
        .unwrap()
    {
        CertificateStatus::SupersededBy {
            later_entries,
            checked_at,
            cases,
        } => {
            assert!(cases.is_empty());
            Ok((later_entries, checked_at))
        }
        state => Err(format!(
            "backdated in-scope posting did not supersede report: {state:?}"
        )),
    };
    let (later_entries, checked_at) =
        superseded.expect("backdated in-scope posting did not supersede report");
    assert_eq!(later_entries, vec![backdated.entry_ref().vid]);
    assert_eq!(checked_at, book.head().unwrap());
    assert_eq!(
        book.trial_balance(&reader, &["FY2026-P03".into()])
            .unwrap()
            .unwrap()
            .unit_totals[&usd.0],
        (300_000, 300_000)
    );
    assert_eq!(
        book.replay_trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &certificate,
        )
        .unwrap()
        .unwrap(),
        certified.report,
        "replay must never replace the certified coordinate with HEAD"
    );
    assert_eq!(
        book.certify_trial_balance(&reader, selection, Some(before))
            .unwrap()
            .unwrap()
            .certificate
            .canonical_bytes()
            .unwrap(),
        serialized
    );
}

#[test]
fn generic_certificates_replay_exact_reports_and_retain_each_report_family() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    use crate::{CertificateStatus, ReportCertificate, ReportOutput, ReportSelection};
    let (mut book, _, day, _) = certified_fixture();
    let cash = account_vid(book.context().book_id, "1000");
    let at = book.head().unwrap();
    let expected = [
        ReportOutput::ExplainBalance(Box::new(
            book.explain_balance(&producer, cash, "FY2026-P03", Some(at))
                .unwrap()
                .unwrap(),
        )),
        ReportOutput::OpenItems(
            book.open_items_report(&producer, Some(cash), Some(at))
                .unwrap()
                .unwrap(),
        ),
        ReportOutput::OpenItems(
            book.open_items_report(&producer, None, Some(at))
                .unwrap()
                .unwrap(),
        ),
    ];
    let selections = [
        ReportSelection::ExplainBalance {
            account: cash,
            period: "FY2026-P03".into(),
        },
        ReportSelection::OpenItems {
            account: Some(cash),
        },
        ReportSelection::OpenItems { account: None },
    ];
    let mut certified = Vec::new();
    for (selection, expected) in selections.into_iter().zip(expected) {
        let result = book
            .certify_report(&producer, selection.clone(), Some(at))
            .unwrap()
            .unwrap();
        assert_eq!(result.report, expected);
        assert_eq!(result.report.known_at(), at);
        assert_eq!(result.certificate.known_at, at);
        assert_eq!(result.certificate.selection, selection);
        assert_eq!(
            result.certificate.output,
            result.report.canonical_bytes().unwrap()
        );
        assert_eq!(
            result.certificate.output_format(),
            selection.output_format()
        );
        assert!(result.certificate.time_selection.is_none());
        let bytes = result.certificate.canonical_bytes().unwrap();
        assert!(bytes.starts_with(crate::certificate::REPORT_CERTIFICATE_FORMAT));
        assert_eq!(
            ReportCertificate::decode(&bytes).unwrap(),
            result.certificate
        );
        assert_eq!(
            book.replay_report(&producer, &result.certificate)
                .unwrap()
                .unwrap(),
            result.report
        );
        assert_eq!(
            book.replay_trial_balance(
                &Capability::embedded(VId(1), &["read"]).unwrap(),
                &result.certificate,
            )
            .unwrap()
            .unwrap_err()
            .code,
            crate::certificate::code::CERTIFICATE_INVALID,
            "the typed trial-balance API must refuse a different report family"
        );
        certified.push(result);
    }
    assert_eq!(
        book.head().unwrap(),
        at,
        "certification and replay are reads"
    );
    assert_ne!(
        certified[1].certificate.digest, certified[2].certificate.digest,
        "the account filter is part of the certificate identity"
    );
    for result in certified {
        let retained = book
            .retain_certificate(VId(1), &producer, &result.certificate)
            .unwrap()
            .unwrap();
        let loaded = book
            .read_certificate(&producer, &retained.digest)
            .unwrap()
            .unwrap();
        assert_eq!(loaded, result.certificate);
        assert_eq!(
            book.replay_report(&producer, &loaded).unwrap().unwrap(),
            result.report
        );
        assert_eq!(
            book.retain_certificate(VId(1), &producer, &loaded)
                .unwrap()
                .unwrap(),
            retained
        );
        assert_eq!(book.head().unwrap(), retained.recorded_at);
        assert_eq!(
            book.certificate_status(&producer, &loaded)
                .unwrap()
                .unwrap(),
            CertificateStatus::Current {
                checked_at: retained.recorded_at,
            }
        );
    }
    // Trial-balance callers retain the original sequence wire version.
    let trial = book
        .certify_report(
            &producer,
            crate::TrialBalanceSelection::AsOf(day).into(),
            Some(at),
        )
        .unwrap()
        .unwrap();
    assert!(
        trial
            .certificate
            .canonical_bytes()
            .unwrap()
            .starts_with(crate::certificate::CERTIFICATE_FORMAT)
    );
    assert_eq!(
        trial.report,
        ReportOutput::TrialBalance(
            book.balance_as_of(&producer, day, Some(at))
                .unwrap()
                .unwrap()
        )
    );
}

#[test]
fn report_status_respects_account_filters_and_the_complete_explanation_fold() {
    use crate::{CertificateStatus, ReportSelection};
    let (mut book, usd, day, original) = certified_fixture();
    let book_id = book.context().book_id;
    let cash = account_vid(book_id, "1000");
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let explanation = book
        .certify_report(
            &reader,
            ReportSelection::ExplainBalance {
                account: cash,
                period: "FY2026-P03".into(),
            },
            None,
        )
        .unwrap()
        .unwrap();
    let filtered = book
        .certify_report(
            &reader,
            ReportSelection::OpenItems {
                account: Some(cash),
            },
            None,
        )
        .unwrap()
        .unwrap();
    let all = book
        .certify_report(&reader, ReportSelection::OpenItems { account: None }, None)
        .unwrap()
        .unwrap();
    let accounts = [
        AccountSpec {
            code: "2000".into(),
            name: "Other asset".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "7000".into(),
            name: "Other expense".into(),
            account_type: 5,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
    ];
    book.install_chart(
        &accounts,
        VId(1),
        day,
        b"additional-report-accounts",
        &fa_journal::Capability::embedded(VId(1), &["schema_change"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    for result in [&explanation, &filtered, &all] {
        assert!(
            matches!(
                book.certificate_status(&reader, &result.certificate)
                    .unwrap()
                    .unwrap(),
                CertificateStatus::Current { .. }
            ),
            "unrelated accounts with no contributions do not change rendered reports"
        );
    }
    let mut proposal = book
        .read_entry(&reader, original)
        .unwrap()
        .unwrap()
        .unwrap()
        .0
        .proposal;
    proposal.idempotency_key = b"other-accounts-same-period".to_vec();
    for leg in &mut proposal.legs {
        leg.account_ref = if leg.account_ref == cash {
            account_vid(book_id, "2000")
        } else {
            account_vid(book_id, "7000")
        };
    }
    let later = book
        .post(PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(VId(1), &["post"]).unwrap(),
        })
        .unwrap()
        .unwrap()
        .entry_ref()
        .vid;
    assert!(
        matches!(
            book.certificate_status(&reader, &filtered.certificate)
                .unwrap()
                .unwrap(),
            CertificateStatus::Current { .. }
        ),
        "the filtered open-item report excludes other accounts"
    );
    for result in [&explanation, &all] {
        assert!(
            matches!(
                book.certificate_status(&reader, &result.certificate)
                    .unwrap()
                    .unwrap(),
                CertificateStatus::SupersededBy { later_entries, .. }
                    if later_entries == vec![later]
            ),
            "an explanation binds the whole period fold; unfiltered open items include every account"
        );
    }
    for result in [&explanation, &filtered, &all] {
        assert_eq!(
            book.replay_report(&reader, &result.certificate)
                .unwrap()
                .unwrap(),
            result.report,
            "a superseded report still replays its exact original output"
        );
    }
    let april = post_rent(
        &mut book,
        usd,
        VId(1),
        DateDay::from_ymd(2026, 4, 15).unwrap(),
        b"april-open-item",
        150_000,
    )
    .unwrap()
    .unwrap()
    .entry_ref()
    .vid;
    assert!(
        matches!(
            book.certificate_status(&reader, &explanation.certificate)
                .unwrap()
                .unwrap(),
            CertificateStatus::SupersededBy { later_entries, .. }
                if later_entries == vec![later]
        ),
        "an April posting does not add to the March explanation's affected entries"
    );
    assert!(
        matches!(
            book.certificate_status(&reader, &filtered.certificate)
                .unwrap()
                .unwrap(),
            CertificateStatus::SupersededBy { later_entries, .. }
                if later_entries == vec![april]
        ),
        "open items have no effective-date cutoff"
    );
}

#[test]
fn report_replay_keeps_historical_account_metadata_and_status_refuses_rebinding() {
    use crate::{ReportOutput, ReportSelection};
    use fa_model::symbols::{property, relation};
    let (mut book, _, _, _) = certified_fixture();
    let cash = account_vid(book.context().book_id, "1000");
    let at = book.head().unwrap();
    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
    let mut results = Vec::new();
    for selection in [
        ReportSelection::ExplainBalance {
            account: cash,
            period: "FY2026-P03".into(),
        },
        ReportSelection::OpenItems {
            account: Some(cash),
        },
        ReportSelection::OpenItems { account: None },
    ] {
        results.push(
            book.certify_report(&read_cap, selection, Some(at))
                .unwrap()
                .unwrap(),
        );
    }
    // This raw rewrite plants corruption; no supported chart operation
    // currently changes an existing account's immutable identity.
    let contexts = book.purposes();
    let mut change = fgdb::WriteBatch::new(relation::HAS_LEG);
    change.set_vertex_property(
        cash,
        property::NAME,
        Some(fa_journal::rows::scalar_text("changed account name", "Changed Cash").unwrap()),
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&contexts.commit(), change)))
            .unwrap();
    let after = book.head().unwrap();
    assert!(after > at);
    assert_eq!(
        book.open_items_report(&read_cap, Some(cash), None)
            .unwrap()
            .unwrap()
            .accounts[&cash]
            .name,
        "Changed Cash"
    );
    assert_eq!(
        book.open_items_report(&read_cap, Some(cash), Some(at))
            .unwrap()
            .unwrap()
            .accounts[&cash]
            .name,
        "Cash"
    );
    assert_eq!(
        book.explain_balance(&read_cap, cash, "FY2026-P03", Some(at))
            .unwrap()
            .unwrap()
            .account_row
            .name,
        "Cash"
    );
    for result in results {
        let replayed = book
            .replay_report(&read_cap, &result.certificate)
            .unwrap()
            .unwrap();
        assert_eq!(replayed, result.report);
        assert!(
            matches!(
                replayed,
                ReportOutput::ExplainBalance(_) | ReportOutput::OpenItems(_)
            ),
            "selected an explanation or open-items report"
        );
        match &replayed {
            ReportOutput::ExplainBalance(report) => assert_eq!(report.account_row.name, "Cash"),
            ReportOutput::OpenItems(report) => assert_eq!(report.accounts[&cash].name, "Cash"),
            ReportOutput::TrialBalance(_)
            | ReportOutput::FunctionalTrialBalance(_)
            | ReportOutput::FunctionalDimensionTrialBalance(_)
            | ReportOutput::Statement(_)
            | ReportOutput::CustomStatement(_)
            | ReportOutput::FunctionalStatement(_)
            | ReportOutput::Consolidation(_)
            | ReportOutput::FunctionalConsolidation(_)
            | ReportOutput::DimensionTrialBalance(_)
            | ReportOutput::RegulatorySchedule(_) => {}
        }
        let refusal = book
            .certificate_status(
                &Capability::embedded(VId(1), &["read"]).unwrap(),
                &result.certificate,
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
        assert_eq!(refusal.exit, fa_journal::exit::VERIFICATION);
    }
    assert_eq!(
        book.head().unwrap(),
        after,
        "replay and status do not repair the chart"
    );
}

#[test]
fn certification_requires_genesis_and_the_historical_runtime_context() {
    use crate::{ReportSelection, TrialBalanceSelection};
    let (book, _, day, _) = certified_fixture();
    let cash = account_vid(book.context().book_id, "1000");
    let at = book.head().unwrap();
    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
    for selection in [
        TrialBalanceSelection::AsOf(day).into(),
        ReportSelection::ExplainBalance {
            account: cash,
            period: "FY2026-P03".into(),
        },
        ReportSelection::OpenItems {
            account: Some(cash),
        },
        ReportSelection::OpenItems { account: None },
    ] {
        let error = book
            .certify_report(&read_cap, selection, Some(CommitSeq(0)))
            .unwrap_err();
        assert!(
            matches!(
                error,
                BookError::Registers(fa_registers::RegisterError::InvalidSelection(_))
            ),
            "{error}"
        );
    }
    let certificate = book
        .certify_report(&read_cap, TrialBalanceSelection::AsOf(day).into(), Some(at))
        .unwrap()
        .unwrap()
        .certificate;
    let mut context = book.context().clone();
    context.calendar = FiscalCalendar::monthly("different-calendar", 1, 1).unwrap();
    let purposes = book.purposes();
    let error = with_store!(&book.store, core => crate::certificate::certify_report(
        &core.db,
        &purposes,
        &context,
        TrialBalanceSelection::AsOf(day).into(),
        Some(at),
    ))
    .unwrap_err();
    assert!(error.to_string().contains("context differs"), "{error}");
    let refusal = with_store!(&book.store, core => crate::certificate::replay_report(
        &core.db,
        &purposes,
        &context,
        &certificate,
    ))
    .unwrap()
    .unwrap_err();
    assert_eq!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
    assert_eq!(book.head().unwrap(), at);
}

#[test]
fn generic_instant_certificates_preserve_the_original_sequence_and_tick_brackets() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    use crate::{ReportCertificate, ReportSelection};
    let (mut book, usd, day, _) = certified_fixture();
    let cash = account_vid(book.context().book_id, "1000");
    let base = fa_time::UtcInstant::parse("2026-03-15T00:00:00Z")
        .unwrap()
        .unix_ns();
    let lower = certificate_tick(&mut book, base + 100, true);
    post_rent(
        &mut book,
        usd,
        VId(1),
        day,
        b"generic-inside-bucket",
        150_000,
    )
    .unwrap()
    .unwrap();
    let selected_at = book.head().unwrap();
    let upper = certificate_tick(&mut book, base + 110, true);
    post_rent(
        &mut book,
        usd,
        VId(1),
        day,
        b"generic-after-bucket",
        150_000,
    )
    .unwrap()
    .unwrap();
    let frontier = book.head().unwrap();
    let mut results = Vec::new();
    for selection in [
        ReportSelection::ExplainBalance {
            account: cash,
            period: "FY2026-P03".into(),
        },
        ReportSelection::OpenItems {
            account: Some(cash),
        },
    ] {
        let result = book
            .certify_report_at_instant(&producer, selection.clone(), base + 105)
            .unwrap()
            .unwrap();
        let time = result.certificate.time_selection.as_ref().unwrap();
        assert_eq!(time.resolution.frontier, frontier.0);
        assert_eq!(time.resolution.resolved_seq, selected_at.0);
        assert_eq!(time.lower_entry, lower.tick.entry);
        assert_eq!(time.upper_entry, Some(upper.tick.entry));
        assert_eq!(result.certificate.known_at, selected_at);
        assert_eq!(
            result.report,
            book.certify_report(&producer, selection, Some(selected_at))
                .unwrap()
                .unwrap()
                .report
        );
        let encoded = result.certificate.canonical_bytes().unwrap();
        assert!(encoded.starts_with(crate::certificate::REPORT_CERTIFICATE_FORMAT));
        assert_eq!(
            ReportCertificate::decode(&encoded).unwrap(),
            result.certificate
        );
        results.push(result);
    }
    assert_eq!(book.head().unwrap(), frontier);
    certificate_tick(&mut book, base + 120, true);
    for result in results {
        let retained = book
            .retain_certificate(VId(1), &producer, &result.certificate)
            .unwrap()
            .unwrap();
        let loaded = book
            .read_certificate(&producer, &retained.digest)
            .unwrap()
            .unwrap();
        assert_eq!(loaded, result.certificate);
        assert_eq!(
            book.replay_report(&producer, &loaded).unwrap().unwrap(),
            result.report
        );
        let mut altered = loaded;
        altered
            .time_selection
            .as_mut()
            .unwrap()
            .resolution
            .requested_utc_ns += 1;
        let refusal = book
            .replay_report(&producer, &altered)
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
        assert_eq!(book.head().unwrap(), retained.recorded_at);
    }
}

#[test]
fn certificate_status_detects_period_catalog_changes_without_a_new_entry() {
    use crate::{CertificateStatus, TrialBalanceSelection};
    let (mut book, _, day, _) = certified_fixture();
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let certified = book
        .certify_trial_balance(&reader, TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    let original_at = certified.certificate.known_at;
    // Period creation commits one undated SchemaControl with the fiscal
    // year's Period projections (fa-ehd); the control carries no legs.
    // An as-of report displays every discovered period through its cutoff.
    let (born_at, _) = book
        .create_periods(
            2025,
            VId(1),
            &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .unwrap()
        .unwrap();
    let after = book.head().unwrap();
    assert!(after > original_at);
    let current = book
        .certify_trial_balance(&reader, TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    assert_ne!(current.report.periods, certified.report.periods);
    assert_eq!(current.report.rows, certified.report.rows);
    assert_eq!(
        current.certificate.journal_leaves,
        certified.certificate.journal_leaves + 1,
        "the fiscal-year birth is exactly one journaled control"
    );
    let (control, recorded) = book
        .read_entry(
            &reader,
            fa_journal::period_creation::creation_vid(book.context(), 2025),
        )
        .unwrap()
        .unwrap()
        .expect("the retained birth control");
    assert_eq!(recorded, born_at);
    assert_eq!(control.proposal.class, EntryClass::SCHEMA_CONTROL);
    assert!(
        control.proposal.legs.is_empty(),
        "no later accounting Entry can explain this period-membership change"
    );
    let refusal = book
        .certificate_status(&reader, &certified.certificate)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
    assert_eq!(refusal.exit, fa_journal::exit::VERIFICATION);
    assert_eq!(
        book.replay_trial_balance(&reader, &certified.certificate)
            .unwrap()
            .unwrap(),
        certified.report,
        "metadata changes do not rewrite the original historical report"
    );
    assert_eq!(
        book.certificate_status(&reader, &current.certificate)
            .unwrap()
            .unwrap(),
        CertificateStatus::Current { checked_at: after }
    );
    assert_eq!(book.head().unwrap(), after);
}

#[test]
fn native_certificate_retention_requires_produce() {
    use crate::TrialBalanceSelection;
    let (mut book, _, day, _) = certified_fixture();
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let certified = book
        .certify_trial_balance(&reader, TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    let before = book.head().unwrap();
    let refused = book
        .retain_certificate(VId(1), &reader, &certified.certificate)
        .unwrap()
        .unwrap_err();
    assert_eq!((refused.code, refused.exit), ("FA-REF-011", 7));
    assert!(refused.message.contains("produce"));
    assert_eq!(book.head().unwrap(), before);
    assert!(
        book.read_certificate(&reader, &certified.certificate.digest)
            .unwrap()
            .is_err()
    );

    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    let retained = book
        .retain_certificate(VId(1), &producer, &certified.certificate)
        .unwrap()
        .unwrap();
    assert!(retained.recorded_at > before);
    assert_eq!(
        book.read_certificate(&producer, &retained.digest)
            .unwrap()
            .unwrap(),
        certified.certificate
    );
    let published = book.head().unwrap();
    assert_eq!(
        book.retain_certificate(VId(1), &producer, &certified.certificate)
            .unwrap()
            .unwrap(),
        retained
    );
    assert_eq!(
        book.head().unwrap(),
        published,
        "exact retry publishes nothing"
    );
    assert_eq!(
        book.retain_certificate(VId(1), &reader, &certified.certificate)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011",
        "an existing locator does not grant retention authority"
    );
    assert_eq!(book.head().unwrap(), published);
}

#[test]
fn native_certificate_retention_checks_presented_and_current_authority() {
    use crate::TrialBalanceSelection;
    use fa_policy::{Op, Profile, possession_digest};

    let (mut book, _, day, _) = certified_fixture();
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let certified = book
        .certify_trial_balance(&reader, TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    let original_bytes = certified.certificate.canonical_bytes().unwrap();
    let original_fold = book
        .trial_balance(&reader, &["FY2026-P03".to_string()])
        .unwrap()
        .unwrap();
    let agent_report = book
        .certify_trial_balance(
            &reader,
            TrialBalanceSelection::Activity(vec!["FY2026-P03".to_string()]),
            Some(certified.certificate.known_at),
        )
        .unwrap()
        .unwrap();
    let issuer = Capability::embedded(VId(62), &["issue_capability", "read", "produce"]).unwrap();
    let principal = VId(63);
    let producer = Capability::new(
        principal,
        Profile::Human,
        &[Op::Read, Op::Produce],
        issuer.holder(),
    )
    .unwrap()
    .for_books(&[certified.certificate.book_id])
    .unwrap()
    .holder_bound(possession_digest(&[63; 32]));
    let agent = Capability::new(
        VId(64),
        Profile::Agent,
        &[Op::Read, Op::Produce],
        issuer.holder(),
    )
    .unwrap()
    .on_branch(Id128::TRUNK)
    .unwrap()
    .holder_bound(possession_digest(&[64; 32]));
    for (capability, key) in [
        (&producer, b"issue-certificate-producer".as_slice()),
        (&agent, b"issue-agent-certificate-producer".as_slice()),
    ] {
        book.issue_capability(
            issuer.clone(),
            capability.clone(),
            day,
            key,
            "Explicit certificate production authority",
        )
        .unwrap()
        .unwrap();
    }
    let owner = Capability::embedded(principal, &["read", "produce"]).unwrap();
    let before_retention = book.head().unwrap();
    let refusals = [
        (
            "missing read",
            principal,
            Capability::embedded(principal, &["produce"]).unwrap(),
            "FA-REF-011",
        ),
        (
            "missing produce",
            principal,
            Capability::embedded(principal, &["read"]).unwrap(),
            "FA-REF-011",
        ),
        ("wrong holder", VId(65), producer.clone(), "FA-REF-011"),
        (
            "excluded book",
            principal,
            owner.clone().for_books(&[Id128([0xd1; 16])]).unwrap(),
            "FA-REF-011",
        ),
        (
            "expired now",
            principal,
            owner.clone().expiring_at(before_retention),
            "FA-REF-014",
        ),
        (
            "account scope",
            principal,
            owner.clone().for_accounts(&["1000"]).unwrap(),
            "FA-REF-011",
        ),
        (
            "period scope",
            principal,
            owner.clone().for_periods(&["FY2026-P03"]).unwrap(),
            "FA-REF-011",
        ),
        (
            "effective scope",
            principal,
            owner.clone().effective_through(day),
            "FA-REF-011",
        ),
        (
            "known-at scope",
            principal,
            owner.clone().known_at_most(certified.certificate.known_at),
            "FA-REF-011",
        ),
        (
            "other branch scope",
            principal,
            owner.clone().on_branch(Id128([0xd2; 16])).unwrap(),
            "FA-REF-011",
        ),
        (
            "unissued holder-bound capability",
            principal,
            owner.holder_bound(possession_digest(&[65; 32])),
            "FA-REF-156",
        ),
    ];
    let mut retained = None;
    for existing in [false, true] {
        if existing {
            let stored = book
                .retain_certificate(principal, &producer, &certified.certificate)
                .unwrap()
                .unwrap();
            assert!(stored.recorded_at > before_retention);
            retained = Some(stored);
        }
        for (case, actor, capability, code) in &refusals {
            let before = book.head().unwrap();
            let outcome = book
                .retain_certificate(*actor, capability, &certified.certificate)
                .unwrap();
            assert_eq!(book.head().unwrap(), before, "{case}, existing={existing}");
            let refusal = outcome.unwrap_err();
            assert_eq!((refusal.code, refusal.exit), (*code, 7), "{case}");
            let loaded = book
                .read_certificate(&reader, &certified.certificate.digest)
                .unwrap();
            if existing {
                assert_eq!(loaded.unwrap().canonical_bytes().unwrap(), original_bytes);
            } else {
                assert_eq!(loaded.unwrap_err().code, "FA-REF-150");
            }
        }
    }
    let stored = retained.unwrap();
    let published = book.head().unwrap();
    assert_eq!(
        book.retain_certificate(principal, &producer, &certified.certificate)
            .unwrap()
            .unwrap(),
        stored
    );
    assert_eq!(book.head().unwrap(), published);
    assert_eq!(
        book.replay_trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &certified.certificate,
        )
        .unwrap()
        .unwrap(),
        certified.report
    );

    // Production is metadata, not an Agent accounting post to trunk. Require
    // a genuinely new artifact so an idempotent shortcut cannot fake admission.
    assert_eq!(agent.profile(), Profile::Agent);
    assert_ne!(agent_report.certificate.digest, stored.digest);
    let agent_stored = book
        .retain_certificate(agent.holder(), &agent, &agent_report.certificate)
        .unwrap()
        .unwrap();
    assert!(agent_stored.recorded_at > published);
    assert_eq!(
        book.read_certificate(&reader, &agent_stored.digest)
            .unwrap()
            .unwrap(),
        agent_report.certificate
    );
    let after_fold = book
        .trial_balance(&reader, &["FY2026-P03".to_string()])
        .unwrap()
        .unwrap();
    assert_eq!(after_fold.known_at, agent_stored.recorded_at);
    assert_eq!(after_fold.rows, original_fold.rows);
    assert_eq!(after_fold.unit_totals, original_fold.unit_totals);
    assert_eq!(
        after_fold.pending_unit_totals,
        original_fold.pending_unit_totals
    );
    assert_eq!(after_fold.periods, original_fold.periods);
    assert_eq!(
        after_fold.effective_through,
        original_fold.effective_through
    );
    assert_eq!(after_fold.activity, original_fold.activity);
    assert_eq!(
        book.trial_balance_at(
            &reader,
            &["FY2026-P03".to_string()],
            Some(original_fold.known_at),
        )
        .unwrap()
        .unwrap(),
        original_fold
    );

    for (revoked, actor, capability, certificate, key) in [
        (
            producer.commitment().unwrap(),
            principal,
            &producer,
            &certified.certificate,
            b"revoke-certificate-producer".as_slice(),
        ),
        (
            issuer.commitment().unwrap(),
            agent.holder(),
            &agent,
            &agent_report.certificate,
            b"revoke-certificate-issuer".as_slice(),
        ),
    ] {
        book.revoke_capability(
            Capability::embedded(VId(66), &["issue_capability"]).unwrap(),
            revoked,
            day,
            key,
            "Withdraw certificate production authority",
        )
        .unwrap()
        .unwrap();
        let before = book.head().unwrap();
        let refusal = book
            .retain_certificate(actor, capability, certificate)
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-023", 7));
        assert_eq!(book.head().unwrap(), before);
    }
    assert_eq!(
        book.read_certificate(&reader, &stored.digest)
            .unwrap()
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        original_bytes
    );
}

#[test]
fn retained_certificates_are_idempotent_without_changing_the_certified_report() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    use crate::{CertificateStatus, TrialBalanceSelection};
    let (mut book, _, day, _) = certified_fixture();
    let certified = book
        .certify_trial_balance(&producer, TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    let original_bytes = certified.certificate.canonical_bytes().unwrap();
    let original_at = certified.certificate.known_at;
    let retained = book
        .retain_certificate(VId(1), &producer, &certified.certificate)
        .unwrap()
        .unwrap();
    assert_eq!(retained.digest, certified.certificate.digest);
    assert!(retained.recorded_at > original_at);
    assert_eq!(book.head().unwrap(), retained.recorded_at);
    assert_eq!(
        book.read_certificate(&producer, &retained.digest)
            .unwrap()
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        original_bytes
    );
    assert_eq!(
        book.retain_certificate(VId(1), &producer, &certified.certificate)
            .unwrap()
            .unwrap(),
        retained,
        "retention retries return the original storage outcome"
    );
    assert_eq!(book.head().unwrap(), retained.recorded_at);
    assert_eq!(
        book.replay_trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &certified.certificate,
        )
        .unwrap()
        .unwrap(),
        certified.report
    );
    assert_eq!(
        book.certificate_status(&producer, &certified.certificate)
            .unwrap()
            .unwrap(),
        CertificateStatus::Current {
            checked_at: retained.recorded_at,
        }
    );
    let after = book
        .certify_trial_balance(&producer, TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    assert_eq!(
        after.certificate.journal_root,
        certified.certificate.journal_root
    );
    assert_eq!(
        after.certificate.journal_leaves, certified.certificate.journal_leaves,
        "retaining a report creates no accounting Entry"
    );
    let original_again = book
        .certify_trial_balance(
            &producer,
            TrialBalanceSelection::AsOf(day),
            Some(original_at),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        original_again.certificate.canonical_bytes().unwrap(),
        original_bytes
    );

    let before_refusal = book.head().unwrap();
    let mut altered = certified.certificate.clone();
    altered.output[0] ^= 1;
    let refusal = book
        .retain_certificate(VId(1), &producer, &altered)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
    assert_eq!(book.head().unwrap(), before_refusal);
    assert_eq!(
        book.read_certificate(&producer, &[0xe7; 32])
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-150"
    );

    let (foreign_spec, _) = spec(Id128([0xd1; 16]));
    let mut foreign = Book::create_memory(
        BookKeys::for_development(0xd1),
        foreign_spec,
        Entropy::deterministic(209),
    )
    .unwrap();
    let foreign_head = foreign.head().unwrap();
    let refusal = foreign
        .retain_certificate(VId(1), &producer, &certified.certificate)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
    assert_eq!(foreign.head().unwrap(), foreign_head);
}

#[test]
fn historical_inline_certificate_retries_do_not_reselect_placement() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    use crate::TrialBalanceSelection;
    use fa_model::symbols::{label, property, relation};
    use fgdb_types::CanonicalScalar;

    let (mut book, usd, day, original) = certified_fixture();
    let template = book
        .read_entry(&producer, original)
        .unwrap()
        .unwrap()
        .unwrap()
        .0
        .proposal;
    let mut selected = None;
    // Add distinct, posted leaf accounts: more entries on the same
    // accounts change totals, but do not add trial-balance rows. Do not
    // pad a certificate or alter its committed output to create a size.
    for n in 0..128 {
        let certified = book
            .certify_trial_balance(&producer, TrialBalanceSelection::AsOf(day), None)
            .unwrap()
            .unwrap();
        assert_eq!(certified.report.rows.len(), n + 2);
        let bytes = certified.certificate.canonical_bytes().unwrap();
        let payload = CanonicalScalar::bytes(bytes.clone()).unwrap();
        if payload.canonical_encoded_len().unwrap()
            > crate::certificate_store::MAX_INLINE_CERTIFICATE_BYTES
        {
            selected = Some((certified, bytes, payload));
            break;
        }
        let code = format!("7{n:03}");
        book.install_chart(
            &[AccountSpec {
                code: code.clone(),
                name: format!("Rent allocation {n}"),
                account_type: 5,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            }],
            VId(1),
            day,
            format!("legacy-inline-chart-{n}").as_bytes(),
            &fa_journal::Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .unwrap()
        .unwrap();
        let mut proposal = template.clone();
        proposal.idempotency_key = format!("legacy-inline-rent-{n}").into_bytes();
        proposal.legs[0].account_ref = account_vid(book.context().book_id, &code);
        book.post(PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(VId(1), &["post"]).unwrap(),
        })
        .unwrap()
        .unwrap();
    }
    let (certified, bytes, payload) =
        selected.expect("the bounded real history crosses the inline policy cutoff");
    let certificate = certified.certificate;
    let vid =
        crate::certificate_store::certificate_vid(book.context().book_id, &certificate.digest);

    // Reproduce the historical producer's first retention, which always
    // stored canonical bytes inline. Native admission must accept the
    // complete row: a format-valid but oversized fixture is not enough.
    let mut properties = vec![
        (property::FA_PAYLOAD, payload),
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
            .expect("the historical inline representation fits the native row");
    let recorded_at = book.head().unwrap();
    assert!(recorded_at > certificate.known_at);

    assert_eq!(
        book.read_certificate(&producer, &certificate.digest)
            .unwrap()
            .unwrap(),
        certificate
    );
    assert_eq!(
        book.replay_trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &certificate,
        )
        .unwrap()
        .unwrap(),
        certified.report
    );
    let retained = book
        .retain_certificate(VId(1), &producer, &certificate)
        .unwrap()
        .unwrap();
    assert_eq!(retained.digest, certificate.digest);
    assert_eq!(retained.recorded_at, recorded_at);
    assert_eq!(book.head().unwrap(), recorded_at);
    let row = with_store!(&book.store, core => core.db.vertex(vid))
        .unwrap()
        .unwrap();
    assert_eq!(row.created_at, recorded_at);
    assert_eq!(
        fa_journal::rows::bytes(&row, property::FA_PAYLOAD, "historical certificate").unwrap(),
        bytes,
        "retry preserves the original inline bytes despite the new placement policy"
    );
}

#[test]
fn initial_certificate_retention_can_follow_unrelated_commits() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    use crate::TrialBalanceSelection;

    let (mut book, _, day, _) = certified_fixture();
    let certified = book
        .certify_trial_balance(&producer, TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    let original_bytes = certified.certificate.canonical_bytes().unwrap();
    let document = fa_journal::Document {
        book_id: book.context().book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: VId(1),
        bytes: b"Unrelated document recorded before delayed certificate retention".to_vec(),
    };
    book.add_document(&document).unwrap().unwrap();
    let after_unrelated = book.head().unwrap();
    assert!(after_unrelated > certified.certificate.known_at);
    let retained = book
        .retain_certificate(VId(1), &producer, &certified.certificate)
        .unwrap()
        .unwrap();
    assert!(retained.recorded_at > after_unrelated);
    assert_eq!(
        book.read_certificate(&producer, &retained.digest)
            .unwrap()
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        original_bytes
    );
    assert_eq!(
        book.retain_certificate(VId(1), &producer, &certified.certificate)
            .unwrap()
            .unwrap(),
        retained
    );
    assert_eq!(
        book.replay_trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &certified.certificate,
        )
        .unwrap()
        .unwrap(),
        certified.report,
        "delayed retention preserves the original historical report"
    );
    assert_eq!(book.head().unwrap(), retained.recorded_at);
}
