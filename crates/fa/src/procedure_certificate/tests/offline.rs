//! Real producer artifacts must cross the dependency-free verifier boundary.
//! The forged outputs below have repaired public hashes and replacement pins:
//! only reconstruction from the authenticated complete prefix can reject them.

use super::*;
use crate::foreign_money::ValuedAtParAsync;
use fa_verify::report::{VerifiedReport, verify_report_expected};

#[path = "offline/account_screens.rs"]
mod account_screens;
#[path = "offline/benford_digits.rs"]
mod benford_digits;
#[path = "offline/cutoff.rs"]
mod cutoff;

#[path = "offline/correction_history.rs"]
mod correction_history;
#[path = "offline/jet.rs"]
mod jet;
#[path = "offline/journal_metadata.rs"]
mod journal_metadata;

#[path = "offline/libr.rs"]
mod libr;
#[path = "offline/number_analytics.rs"]
mod number_analytics;
#[path = "offline/open_items_aging.rs"]
mod open_items_aging;
#[path = "offline/ordered_trace.rs"]
mod ordered_trace;
#[path = "offline/party_graph.rs"]
mod party_graph;
#[path = "offline/ponzi.rs"]
mod ponzi;
#[path = "offline/portable_graph.rs"]
mod portable_graph;
#[path = "offline/pro_rata.rs"]
mod pro_rata;
#[path = "offline/profile_admission.rs"]
mod profile_admission;
#[path = "offline/relative_size_factor.rs"]
mod relative_size_factor;
#[path = "offline/round_trips.rs"]
mod round_trips;
#[path = "offline/structuring.rs"]
mod structuring;
#[path = "offline/unusual_accounts.rs"]
mod unusual_accounts;

fn round_request(f: &Fixture, power: i128, through: Option<DateDay>) -> ProcedureRequest {
    let mut request =
        ProcedureRequest::new("jet.round_amounts", catalog::Inputs::default()).unwrap();
    request.parameters = request.parameters.set("round_power", power).unwrap();
    request.known_at = Some(f.head());
    request.effective_through = through;
    request
}

fn exact_duplicate_request(f: &Fixture) -> ProcedureRequest {
    let mut request =
        ProcedureRequest::new("duplicates.same_same_same", catalog::Inputs::default()).unwrap();
    request.known_at = Some(f.head());
    request
}

fn benford_request(f: &Fixture, parameters: &[(&str, i128)]) -> ProcedureRequest {
    let mut request =
        ProcedureRequest::new("benford.first_digit", catalog::Inputs::default()).unwrap();
    for &(name, value) in parameters {
        request.parameters = request.parameters.set(name, value).unwrap();
    }
    request.known_at = Some(f.head());
    request
}

fn produce(f: &mut Fixture, certificate: &ProcedureCertificate) -> crate::ProducedBundle {
    let cx = f.cx();
    f.runtime
        .block_on(f.book.checkpoint(&cx, PRINCIPAL, &cap(&["witness"])))
        .unwrap()
        .unwrap();
    let before = f.head();
    let result = f
        .runtime
        .block_on(f.book.produce_procedure_report_bundle(
            &cx,
            PRINCIPAL,
            &cap(&["read", "produce"]),
            None,
            certificate,
        ))
        .unwrap()
        .unwrap()
        .expect("checkpoint covers the original native procedure inputs");
    assert_eq!(
        f.head(),
        before,
        "production must not publish journal effects"
    );
    result
}

fn verify(
    produced: &crate::ProducedBundle,
    certificate: &ProcedureCertificate,
    key: [u8; 32],
) -> VerifiedReport {
    let checkpoint = fa_verify::verify_checkpoint(&produced.checkpoint.bytes, &[key]).unwrap();
    let result = verify_report_expected(
        &produced.bundle.bytes,
        &[key],
        Some(&checkpoint.checkpoint),
        Some(&produced.receipt),
        Some(certificate.digest()),
    )
    .expect("independent reconstruction must agree with the retained native result");
    assert_eq!(result.certificate_digest, *certificate.digest());
    assert_eq!(result.known_at, certificate.known_at().0);
    assert_eq!(result.output, certificate.output());
    assert!(result.receipt.is_some());
    result
}

fn template(f: &Fixture, source: VId, key: &[u8], date: u8) -> EntryPayload {
    let (entry, _) = f.book.read_entry(&f.cx(), source).unwrap().unwrap();
    let mut proposal = entry.proposal;
    proposal.idempotency_key = key.to_vec();
    proposal.effective_date = day(date);
    proposal.effective_period = None;
    proposal
}

fn post(f: &mut Fixture, proposal: EntryPayload) -> VId {
    let cx = f.cx();
    let proposal = f.runtime.block_on(f.book.at_par(&cx, proposal));
    f.runtime
        .block_on(f.book.post(
            &cx,
            PostRequest {
                proposal,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: cap(&["post"]),
            },
        ))
        .unwrap()
        .unwrap()
        .entry_ref()
        .vid
}

fn reversal(f: &Fixture, source: VId, key: &[u8], date: u8) -> EntryPayload {
    let (entry, _) = f.book.read_entry(&f.cx(), source).unwrap().unwrap();
    let target = fa_model::EntryRef {
        vid: source,
        entry_digest: entry.entry_digest,
    };
    let mut proposal = template(f, source, key, date);
    proposal.class = EntryClass::REVERSAL;
    proposal.supersession = vec![fa_model::Supersession {
        target,
        kind: fa_model::SupersessionKind::Reverses,
        reason_code: 1,
    }];
    for leg in &mut proposal.legs {
        leg.side = match leg.side {
            Side::Debit => Side::Credit,
            Side::Credit => Side::Debit,
        };
        leg.settles.clear();
    }
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    proposal
}

fn reverse(f: &mut Fixture, source: VId, key: &[u8], date: u8) -> VId {
    let proposal = reversal(f, source, key, date);
    post(f, proposal)
}

fn replace(
    f: &mut Fixture,
    source: VId,
    key: &[u8],
    undo_day: u8,
    corrected_day: u8,
    amount: i128,
) -> (VId, VId) {
    let undo = reversal(f, source, &[key, b":undo"].concat(), undo_day);
    let mut corrected = template(f, source, key, corrected_day);
    corrected.class = EntryClass::REPLACEMENT;
    corrected.supersession = vec![fa_model::Supersession {
        target: undo.supersession[0].target,
        kind: fa_model::SupersessionKind::Replaces,
        reason_code: 1,
    }];
    for leg in &mut corrected.legs {
        leg.amount.mantissa = amount;
        leg.settles.clear();
    }
    corrected.unit_totals = EntryPayload::fold_unit_totals(&corrected.legs).unwrap();
    let request = |proposal| PostRequest {
        proposal,
        approvals: Vec::new(),
        plan_certificate: None,
        capability: cap(&["post"]),
    };
    let cx = f.cx();
    let (undo, corrected) = f
        .runtime
        .block_on(
            f.book
                .post_replacement_pair(&cx, request(undo), request(corrected)),
        )
        .unwrap()
        .unwrap();
    (undo.entry_ref().vid, corrected.entry_ref().vid)
}

fn pay_corrected(f: &mut Fixture, corrected: VId) -> VId {
    let (entry, _) = f.book.read_entry(&f.cx(), corrected).unwrap().unwrap();
    let target = fa_model::EntryRef {
        vid: corrected,
        entry_digest: entry.entry_digest,
    };
    let mut proposal = template(f, corrected, b"offline-paid-correction", 30);
    proposal.class = EntryClass::ORIGINAL;
    proposal.supersession.clear();
    proposal.legs = vec![
        LegPayload::simple(Side::Credit, f.id("1000"), Amount::new(f.unit, 50_000)),
        LegPayload::simple(Side::Debit, f.id("1010"), Amount::new(f.unit, 50_000)),
    ];
    proposal.legs[0].settles.push(fa_model::Settlement {
        target,
        ordinal: 1,
        amount: Amount::new(f.unit, 50_000),
    });
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    post(f, proposal)
}

fn partial_round(f: &mut Fixture, source: VId) -> VId {
    let mut proposal = template(f, source, b"offline-partial-round", 3);
    proposal.legs = vec![
        LegPayload::simple(Side::Credit, f.id("3000"), Amount::new(f.unit, 100_000)),
        LegPayload::simple(Side::Debit, f.id("1000"), Amount::new(f.unit, 99_999)),
        LegPayload::simple(Side::Debit, f.id("1010"), Amount::new(f.unit, 1)),
    ];
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    post(f, proposal)
}

fn replace_certificate(bundle: &[u8], certificate: &ProcedureCertificate) -> Vec<u8> {
    let mut r = Reader::new(bundle);
    let format = r.bytes(64, "format").unwrap();
    let major = r.u16("major").unwrap();
    let minor = r.u16("minor").unwrap();
    r.bytes(MAX_PROCEDURE_CERTIFICATE_BYTES, "certificate")
        .unwrap();
    let mut w = Writer::new();
    w.bytes(format)
        .u16(major)
        .u16(minor)
        .bytes(&certificate.canonical_bytes().unwrap())
        .fixed(&bundle[r.offset()..]);
    w.finish().unwrap()
}

/// Give the negative control a consistent run/finding version before asking a
/// recipient to verify it. Native witnesses are specific to a procedure version.
fn change_report_version(certificate: &mut ProcedureCertificate, version: u16) {
    certificate.report.version = version;
    for finding in &mut certificate.report.findings {
        finding.version = version;
    }
    if !certificate.extended_inputs.is_empty()
        && !extended::has_retained_closure(&certificate.report.procedure, version)
    {
        let refusal = extended::validate(certificate).unwrap_err();
        assert_eq!(refusal.exit, 8);
        assert!(
            refusal
                .message
                .contains("unexpected extended native inputs")
        );
        certificate.extended_inputs.clear();
    }
}

pub(super) fn reseal(certificate: &mut ProcedureCertificate) {
    let run = &mut certificate.report;
    let mut parameters = Writer::new();
    parameters.str(&run.procedure).u16(run.version);
    parameters.list(&run.parameters, |w, (name, value)| {
        w.str(name).i128(*value);
    });
    parameters.list(&run.inputs, |w, (name, value)| {
        w.str(name).str(value);
    });
    run.parameters_digest = raw_digest(
        fa_lantern::PARAMETERS_DIGEST_DOMAIN,
        &parameters.finish().unwrap(),
    );
    // Keep negative vectors canonical even when their severity, amount or
    // citation changes move a finding to a different position in the ranking.
    run.findings.sort_by(|a, b| {
        let cites = |finding: &Finding| {
            finding
                .cites
                .iter()
                .map(|cite| cite.canonical_bytes().unwrap())
                .collect::<Vec<_>>()
        };
        b.severity
            .cmp(&a.severity)
            .then(b.statistic.value.cmp(&a.statistic.value))
            .then_with(|| cites(a).cmp(&cites(b)))
            .then_with(|| a.narrative.cmp(&b.narrative))
    });
    let mut findings = Writer::new();
    findings
        .str(&run.procedure)
        .u16(run.version)
        .fixed(&run.parameters_digest)
        .fixed(&run.inputs_digest);
    run.coordinate.encode(&mut findings);
    findings.list(&run.findings, |w, finding| finding.encode(w));
    run.findings_digest = raw_digest(
        fa_lantern::FINDINGS_DIGEST_DOMAIN,
        &findings.finish().unwrap(),
    );
    run.decision_card_digest = run.decision_card.digest().unwrap();
    // The calibration is not in the bytes: the decoder derives it from the
    // procedure, version and parameters, which a negative may have changed.
    run.calibration = fa_lantern::CalibrationStatus::for_procedure_with_params(
        &run.procedure,
        run.version,
        &run.parameters,
        None,
    );
    certificate.output = encode_run(run).unwrap();
    certificate.digest = domain_digest(CERTIFICATE_DOMAIN, &[&certificate.body().unwrap()]);
    assert_eq!(
        ProcedureCertificate::decode(&certificate.canonical_bytes().unwrap()).unwrap(),
        *certificate,
        "the negative must pass the producer's integrity-only decoder"
    );
}

#[test]
fn benford_replays_signed_currency_side_and_account_type_populations_across_corrections() {
    use fa_verify::report::VerifiedProcedureStatistic;

    let mut f = Fixture::new(135);
    let (first, _) = f.post(5, "3000", "6000", 100, false);
    f.post(6, "3000", "6000", 90_000, false);
    f.post(7, "3000", "1000", 20_000, false);
    f.post(8, "3000", "6000", 99, false);
    let mut yen = template(&f, first, b"benford-yen", 9);
    let jpy = f.book.context().units.lookup("JPY").unwrap();
    for leg in &mut yen.legs {
        leg.amount = Amount::new(jpy, 7);
    }
    yen.unit_totals = EntryPayload::fold_unit_totals(&yen.legs).unwrap();
    post(&mut f, yen);
    let cx = f.cx();
    for (code, kind) in [("1100", AccountType::ASSET), ("3100", AccountType::EQUITY)] {
        f.runtime
            .block_on(f.book.open_account(
                &cx,
                &AccountSpec {
                    code: code.into(),
                    name: code.into(),
                    account_type: kind.0,
                    normal_balance: u8::from(kind == AccountType::EQUITY),
                    is_leaf: true,
                    unit_policy: UnitPolicy::AnyUnit,
                    parent_code: None,
                    limit: None,
                },
                day(1),
                None,
                PRINCIPAL,
                day(1),
                code.as_bytes(),
                &cap(&["schema_change"]),
            ))
            .unwrap()
            .unwrap();
    }
    let mut shares = template(&f, first, b"benford-shares", 9);
    let share = f.book.context().units.lookup("SHARE").unwrap();
    shares.legs = vec![
        LegPayload::simple(Side::Debit, f.id("1100"), Amount::new(share, 9_000_000)),
        LegPayload::simple(Side::Credit, f.id("3100"), Amount::new(share, 9_000_000)),
    ];
    shares.unit_totals = EntryPayload::fold_unit_totals(&shares.legs).unwrap();
    post(&mut f, shares);

    let mut cases = Vec::new();
    for (name, settings, counts, scored) in [
        (
            "all USD debits",
            vec![("min_population", 1)],
            [1, 1, 0, 0, 0, 0, 0, 0, 1],
            true,
        ),
        (
            "expense",
            vec![("min_population", 1), ("account_type", 5)],
            [1, 0, 0, 0, 0, 0, 0, 0, 1],
            true,
        ),
        (
            "equity credits",
            vec![("min_population", 1), ("account_type", 3), ("side", 1)],
            [1, 1, 0, 0, 0, 0, 0, 0, 1],
            true,
        ),
        (
            "empty expense credits",
            vec![("min_population", 1), ("account_type", 5), ("side", 1)],
            [0; 9],
            false,
        ),
        (
            "JPY",
            vec![("min_population", 1), ("currency_iso4217", 392)],
            [0, 0, 0, 0, 0, 0, 1, 0, 0],
            true,
        ),
        (
            "below minimum",
            Vec::new(),
            [1, 1, 0, 0, 0, 0, 0, 0, 1],
            false,
        ),
    ] {
        let certified = f.certify(&benford_request(&f, &settings));
        cases.push((name, certified, counts, scored));
    }
    let original_frontier = f.head();
    let undo = reverse(&mut f, first, b"benford-undo", 10);
    f.post(5, "3000", "6000", 40_000, false);
    let expense = [("min_population", 1), ("account_type", 5)];
    cases.push((
        "corrected",
        f.certify(&benford_request(&f, &expense)),
        [0, 0, 0, 1, 0, 0, 0, 0, 1],
        true,
    ));
    reverse(&mut f, undo, b"benford-restore", 11);
    cases.push((
        "restored",
        f.certify(&benford_request(&f, &expense)),
        [1, 0, 0, 1, 0, 0, 0, 0, 1],
        true,
    ));
    let key = f.book.checkpoint_public_key();
    for (name, certified, counts, scored) in cases {
        assert_eq!(
            f.book
                .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &certified.certificate)
                .unwrap()
                .unwrap(),
            certified.report,
            "{name}"
        );
        let produced = produce(&mut f, &certified.certificate);
        let result = verify(&produced, &certified.certificate, key);
        assert!(result.checkpoint.checkpoint.through_seq > original_frontier.0);
        let verified = result.procedure.unwrap();
        assert_eq!(
            verified.live_entries, certified.report.work.entries,
            "{name}"
        );
        assert_eq!(verified.live_legs, certified.report.work.legs, "{name}");
        assert_eq!(verified.comparisons, 0);
        assert_eq!(verified.findings.len(), 1);
        let finding = &verified.findings[0];
        assert_eq!(finding.entry, None);
        assert_eq!(finding.population, counts.iter().sum::<u64>(), "{name}");
        match &finding.statistic {
            VerifiedProcedureStatistic::FirstDigitMad { counts: actual, .. } => {
                assert!(scored, "{name}");
                assert_eq!(actual, &counts, "{name}");
            }
            VerifiedProcedureStatistic::FirstDigitPopulation { counts: actual } => {
                assert!(!scored, "{name}");
                assert_eq!(actual, &counts, "{name}");
                assert_eq!(finding.severity, 0);
                assert!(finding.narrative.ends_with("no conformity is claimed"));
            }
            other => panic!("unexpected Benford statistic: {other:?}"),
        }
        if name == "expense" {
            let command = fa_verify::cli::run(
                &[
                    "report".into(),
                    "benford.fab".into(),
                    "--key".into(),
                    key.iter().map(|byte| format!("{byte:02x}")).collect(),
                    "--receipt".into(),
                    "benford.receipt".into(),
                    "--json".into(),
                ],
                &|path| match path {
                    "benford.fab" => Ok(produced.bundle.bytes.clone()),
                    "benford.receipt" => Ok(produced.receipt.clone()),
                    _ => Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "unexpected input",
                    )),
                },
            );
            assert_eq!(command.exit, 0, "{}", command.stdout);
            for expected in [
                "\"entry\":null",
                "\"account_type\":5",
                "\"currency_iso4217\":840",
                "\"side\":0",
                "\"scale\":9",
                "\"conformity_scored\":true",
                "\"first_digit_counts\":[1,0,0,0,0,0,0,0,1]",
            ] {
                assert!(
                    command.stdout.contains(expected),
                    "{expected}: {}",
                    command.stdout
                );
            }
        }
    }
}

#[test]
fn benford_replays_a_scored_large_entry_and_all_parameter_decision_features() {
    let mut f = Fixture::new(136);
    let (source, _) = f.post(5, "3000", "6000", 99, false);
    for _ in 1..100 {
        f.post(5, "3000", "6000", 99, false);
    }
    let counts = [301, 176, 125, 97, 79, 67, 58, 51, 46];
    let mut proposal = template(&f, source, b"benford-scored", 6);
    proposal.legs.clear();
    let mut total = 0i128;
    for (index, count) in counts.into_iter().enumerate() {
        let amount = (index as i128 + 1) * 100;
        for _ in 0..count {
            proposal.legs.push(LegPayload::simple(
                Side::Debit,
                f.id("6000"),
                Amount::new(f.unit, amount),
            ));
            total += amount;
        }
    }
    proposal.legs.push(LegPayload::simple(
        Side::Credit,
        f.id("3000"),
        Amount::new(f.unit, total),
    ));
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    post(&mut f, proposal);
    let certified = f.certify(&benford_request(&f, &[("account_type", 5)]));
    assert_eq!(
        certified.report.work,
        Work {
            entries: 101,
            legs: 1201,
            comparisons: 0,
        }
    );
    assert_eq!(certified.report.findings[0].statistic.population, 1000);
    assert_eq!(certified.report.findings[0].statistic.value, 101_116);
    assert_eq!(certified.report.findings[0].statistic.scale, 9);
    assert_eq!(certified.report.findings[0].severity, Severity::Info);
    assert!(certified.report.findings[0].cites.is_empty());
    assert_eq!(
        certified.report.decision_card.chosen.action,
        "registry_default"
    );
    assert_eq!(
        certified.report.decision_card.reason,
        fa_policy::DecisionReason::Uncalibrated
    );
    assert_eq!(certified.report.decision_card.chosen.parameter, 0);
    assert_eq!(certified.report.decision_card.features.len(), 8);
    let produced = produce(&mut f, &certified.certificate);
    let result = verify(
        &produced,
        &certified.certificate,
        f.book.checkpoint_public_key(),
    );
    assert_eq!(
        result.procedure.unwrap().findings[0].statistic,
        fa_verify::report::VerifiedProcedureStatistic::FirstDigitMad {
            counts,
            mad_1e9: 101_116,
            ks_1e9: 242_510,
            chi_square_1e6: Some(2_358),
        }
    );
}

#[test]
fn benford_refuses_resealed_statistics_citations_parameters_and_unsupported_scope() {
    let mut f = Fixture::new(137);
    let (first, _) = f.post(5, "3000", "6000", 100, false);
    f.post(5, "3000", "6000", 900, false);
    f.post(5, "3000", "1000", 200, false);
    let certified = f.certify(&benford_request(
        &f,
        &[("account_type", 5), ("min_population", 1)],
    ));
    let produced = produce(&mut f, &certified.certificate);
    let key = f.book.checkpoint_public_key();
    verify(&produced, &certified.certificate, key);
    for variant in [
        "mad",
        "scale",
        "sample count",
        "histogram",
        "KS",
        "chi-square",
        "severity",
        "citation",
        "work",
        "decision",
    ] {
        let mut forged = certified.certificate.clone();
        let run = &mut forged.report;
        match variant {
            "mad" => run.findings[0].statistic.value += 1,
            "scale" => run.findings[0].statistic.scale = 0,
            "sample count" => run.findings[0].statistic.population += 1,
            "histogram" => {
                run.findings[0].narrative =
                    run.findings[0]
                        .narrative
                        .replacen("counts [1", "counts [2", 1);
            }
            "KS" => {
                run.findings[0].narrative = run.findings[0].narrative.replacen("KS ", "KS 1", 1);
            }
            "chi-square" => {
                run.findings[0].narrative =
                    run.findings[0]
                        .narrative
                        .replacen("chi-square ", "chi-square 1", 1);
            }
            "severity" => run.findings[0].severity = Severity::Info,
            "citation" => run.findings[0].cites.push(Cite::Entry(first)),
            "work" => run.work.legs -= 1,
            "decision" => {
                run.decision_card
                    .features
                    .iter_mut()
                    .find(|feature| feature.name == "param.account_type")
                    .unwrap()
                    .value = 1;
            }
            _ => unreachable!(),
        }
        reseal(&mut forged);
        assert_ne!(forged.output, certified.certificate.output, "{variant}");
        let changed = replace_certificate(&produced.bundle.bytes, &forged);
        assert_eq!(
            verify_report_expected(&changed, &[key], None, None, Some(forged.digest()))
                .unwrap_err()
                .predicate,
            "procedure_recomputation",
            "{variant}"
        );
    }
    // These are valid alternate questions. Even with every public hash and
    // recipient pin repaired, their old population/score/card cannot follow them.
    for (name, value) in [
        ("account_type", 1),
        ("currency_iso4217", 392),
        ("side", 1),
        ("min_population", 500),
        ("mad_close", 1000),
        ("mad_acceptable", 1000),
        ("mad_marginal", 1000),
    ] {
        let mut forged = certified.certificate.clone();
        forged
            .report
            .parameters
            .iter_mut()
            .find(|(key, _)| key == name)
            .unwrap()
            .1 = value;
        forged.check_offline_profile().unwrap();
        reseal(&mut forged);
        let changed = replace_certificate(&produced.bundle.bytes, &forged);
        assert_eq!(
            verify_report_expected(&changed, &[key], None, None, Some(forged.digest()))
                .unwrap_err()
                .predicate,
            "procedure_recomputation",
            "{name}"
        );
    }
    for variant in [
        "old version",
        "cutoff",
        "handle",
        "account type",
        "currency zero",
        "currency bound",
        "side",
        "negative",
        "overflow",
        "missing parameter",
        "unknown parameter",
        "extra parameter",
    ] {
        let mut forged = certified.certificate.clone();
        let run = &mut forged.report;
        match variant {
            "old version" => {
                run.version = 1;
                run.findings[0].version = 1;
            }
            "cutoff" => run.coordinate.effective_through = Some(day(5)),
            "handle" => run.inputs.push(("account".into(), "6000".into())),
            "account type" => run.parameters[0].1 = 9,
            "currency zero" => run.parameters[1].1 = 0,
            "currency bound" => run.parameters[1].1 = 1000,
            "side" => run.parameters[6].1 = 2,
            "negative" => run.parameters[3].1 = -1,
            "overflow" => run.parameters[5].1 = i128::from(u32::MAX) + 1,
            "missing parameter" => {
                run.parameters.remove(0);
            }
            "unknown parameter" => run.parameters[6].0 = "window_days".into(),
            "extra parameter" => run.parameters.push(("window_days".into(), 1)),
            _ => unreachable!(),
        }
        assert_eq!(
            forged.check_offline_profile().unwrap_err().code,
            fa_notary::code::SCOPE_UNSUPPORTED,
            "{variant}"
        );
        reseal(&mut forged);
        let changed = replace_certificate(&produced.bundle.bytes, &forged);
        let refused = verify_report_expected(&changed, &[key], None, None, Some(forged.digest()))
            .unwrap_err();
        assert!(
            matches!(
                refused.predicate,
                "procedure_profile" | "canonical_encoding"
            ),
            "{variant}: {refused}"
        );
    }
    assert!(verify_report_expected(&produced.bundle.bytes, &[key], None, None, None).is_err());
    assert!(
        verify_report_expected(
            &produced.bundle.bytes,
            &[],
            None,
            Some(&produced.receipt),
            Some(certified.certificate.digest()),
        )
        .is_err()
    );
}

#[test]
fn exact_duplicates_replay_offline_at_historical_and_corrected_frontiers() {
    let mut f = Fixture::new(132);
    let empty = f.certify(&exact_duplicate_request(&f));
    assert_eq!(empty.report.work.entries, 0);
    assert_eq!(empty.report.work.legs, 0);
    assert_eq!(empty.report.work.comparisons, empty.report.population);
    let (first, _) = f.post(5, "3000", "1000", 100_000, false);
    let (second, _) = f.post(5, "3000", "1000", 100_000, false);
    f.post(5, "3000", "1000", 100_001, false);
    f.post(6, "3000", "1000", 100_000, false);
    f.post(5, "3000", "1010", 100_000, false);
    let mut reordered = template(&f, first, b"duplicate-reordered-legs", 5);
    reordered.legs.reverse();
    let reordered = post(&mut f, reordered);
    let original = f.certify(&exact_duplicate_request(&f));
    assert_eq!(
        original.report.work,
        Work {
            entries: 6,
            legs: 12,
            comparisons: original.report.population + 12,
        }
    );
    let undo = reverse(&mut f, second, b"duplicate-undo", 7);
    let undone = f.certify(&exact_duplicate_request(&f));
    reverse(&mut f, undo, b"duplicate-restore", 8);
    let restored = f.certify(&exact_duplicate_request(&f));
    let (backdated, _) = f.post(5, "3000", "1000", 100_000, false);
    let later = f.certify(&exact_duplicate_request(&f));
    let (_, replacement) = replace(&mut f, first, b"duplicate-correction", 9, 9, 200_000);
    pay_corrected(&mut f, replacement);
    let corrected = f.certify(&exact_duplicate_request(&f));
    for (certificate, mut members) in [
        (empty.certificate, vec![]),
        (original.certificate, vec![first, second, reordered]),
        (undone.certificate, vec![first, reordered]),
        (restored.certificate, vec![first, second, reordered]),
        (later.certificate, vec![first, second, reordered, backdated]),
        (corrected.certificate, vec![second, reordered, backdated]),
    ] {
        members.sort_unstable();
        let produced = produce(&mut f, &certificate);
        let result = verify(&produced, &certificate, f.book.checkpoint_public_key());
        let run = decode_run(&result.output).unwrap();
        assert_eq!(run.procedure, "duplicates.same_same_same");
        assert_eq!(run.version, 1);
        assert!(run.parameters.is_empty());
        assert!(run.inputs.is_empty());
        assert_eq!(run.coordinate.effective_through, None);
        if members.is_empty() {
            assert!(run.findings.is_empty());
        } else {
            assert_eq!(run.findings.len(), 1);
            assert_eq!(run.findings[0].severity, Severity::Medium);
            assert_eq!(run.findings[0].statistic.name, "entries");
            assert_eq!(run.findings[0].statistic.value, members.len() as i128);
            assert_eq!(
                run.findings[0].cites,
                members.into_iter().map(Cite::Entry).collect::<Vec<_>>()
            );
        }
        let verified = result.procedure.unwrap();
        assert_eq!(verified.comparisons, run.work.comparisons);
        assert_eq!(verified.live_entries, run.work.entries);
        assert_eq!(verified.live_legs, run.work.legs);
    }
}

#[test]
fn exact_duplicates_refuse_resealed_group_members_counts_work_and_decisions() {
    let mut f = Fixture::new(133);
    f.post(5, "3000", "1000", 100_000, false);
    f.post(5, "3000", "1000", 100_000, false);
    f.post(5, "3000", "1000", 100_000, false);
    let (other, _) = f.post(6, "3000", "1000", 100_000, false);
    let certified = f.certify(&exact_duplicate_request(&f));
    let produced = produce(&mut f, &certified.certificate);
    let key = f.book.checkpoint_public_key();
    verify(&produced, &certified.certificate, key);
    for variant in [
        "missing member",
        "wrong member",
        "false count",
        "missing group",
        "comparison work",
        "population",
        "decision population",
    ] {
        let mut forged = certified.certificate.clone();
        let run = &mut forged.report;
        match variant {
            "missing member" => {
                run.findings[0].cites.pop();
            }
            "wrong member" => {
                run.findings[0].cites[0] = Cite::Entry(other);
            }
            "false count" => run.findings[0].statistic.value += 1,
            "missing group" => run.findings.clear(),
            "comparison work" => run.work.comparisons += 1,
            "population" => run.population += 1,
            "decision population" => {
                run.decision_card
                    .features
                    .iter_mut()
                    .find(|feature| feature.name == "population")
                    .unwrap()
                    .value += 1;
            }
            _ => unreachable!(),
        }
        reseal(&mut forged);
        let bundle = replace_certificate(&produced.bundle.bytes, &forged);
        // Accept the repaired outer pin deliberately, so only the independent
        // computation can detect the forged group or complexity witness.
        assert_eq!(
            verify_report_expected(&bundle, &[key], None, None, Some(forged.digest()))
                .expect_err(variant)
                .predicate,
            "procedure_recomputation",
            "{variant}"
        );
    }
    for variant in ["parameter", "version", "cutoff", "input handle"] {
        let mut forged = certified.certificate.clone();
        match variant {
            "parameter" => forged.report.parameters.push(("window_days".into(), 1)),
            "version" => {
                forged.report.version = 2;
                for finding in &mut forged.report.findings {
                    finding.version = 2;
                }
            }
            "cutoff" => forged.report.coordinate.effective_through = Some(day(5)),
            "input handle" => forged.report.inputs.push(("account".into(), "1000".into())),
            _ => unreachable!(),
        }
        reseal(&mut forged);
        let bundle = replace_certificate(&produced.bundle.bytes, &forged);
        let error = verify_report_expected(&bundle, &[key], None, None, Some(forged.digest()))
            .expect_err(variant);
        assert_eq!(
            error.predicate,
            if variant == "input handle" {
                "canonical_encoding"
            } else {
                "procedure_profile"
            },
            "{variant}"
        );
        assert_eq!(
            forged.check_offline_profile().unwrap_err().code,
            fa_notary::code::SCOPE_UNSUPPORTED
        );
    }
    // The native certificate refuses to encode mismatched source/run frontiers
    // before hashes can be repaired. Historical frontier replay is exercised by
    // the genuine artifacts above, produced after subsequent corrections.
    let mut forged = certified.certificate.clone();
    forged.report.coordinate.known_at = CommitSeq(forged.known_at().0 + 1);
    assert_eq!(
        forged.body().unwrap_err().code,
        crate::certificate::code::CERTIFICATE_INVALID
    );
}

#[test]
fn exact_duplicates_require_every_authenticated_group_member_and_recipient_trust() {
    let mut f = Fixture::new(134);
    let (member, _) = f.post(5, "3000", "1000", 100_000, false);
    f.post(5, "3000", "1000", 100_000, false);
    let digest = f
        .book
        .read_entry(&f.cx(), member)
        .unwrap()
        .unwrap()
        .0
        .entry_digest;
    let certified = f.certify(&exact_duplicate_request(&f));
    let produced = produce(&mut f, &certified.certificate);
    let key = f.book.checkpoint_public_key();
    verify(&produced, &certified.certificate, key);
    assert!(verify_report_expected(&produced.bundle.bytes, &[key], None, None, None).is_err());
    assert!(
        verify_report_expected(
            &produced.bundle.bytes,
            &[],
            None,
            Some(&produced.receipt),
            Some(certified.certificate.digest()),
        )
        .is_err()
    );
    let bytes = &produced.bundle.bytes;
    let mut reader = Reader::new(bytes);
    reader.bytes(64, "format").unwrap();
    assert_eq!(reader.u16("major").unwrap(), 2);
    assert_eq!(reader.u16("minor").unwrap(), 0);
    for field in ["certificate", "checkpoint", "prefix"] {
        reader
            .bytes(MAX_PROCEDURE_CERTIFICATE_BYTES, field)
            .unwrap();
    }
    let count_offset = reader.offset();
    let count = reader.u32("records").unwrap();
    let mut member_range = None;
    for _ in 0..count {
        let start = reader.offset();
        reader.u32("proposal length").unwrap();
        let payload = reader
            .bytes(MAX_PROCEDURE_CERTIFICATE_BYTES, "record")
            .unwrap();
        if fa_model::Entry::decode(payload).is_ok_and(|entry| entry.entry_digest == digest) {
            member_range = Some((start, reader.offset()));
        }
    }
    let (start, end) = member_range.expect("the duplicate member is in the authenticated prefix");
    let mut writer = Writer::new();
    writer
        .fixed(&bytes[..count_offset])
        .u32(count - 1)
        .fixed(&bytes[count_offset + 4..start])
        .fixed(&bytes[end..]);
    let omitted = writer.finish().unwrap();
    let mut altered = bytes.clone();
    altered[end - 1] ^= 1;
    for (changed, predicate) in [
        (omitted, "record_completeness"),
        (altered, "record_derivation"),
    ] {
        assert_eq!(
            verify_report_expected(
                &changed,
                &[key],
                None,
                None,
                Some(certified.certificate.digest()),
            )
            .unwrap_err()
            .predicate,
            predicate
        );
    }
}

#[test]
fn native_replay_classifies_invalid_retained_parameters_as_verification() {
    let mut f = Fixture::new(127);
    let (source, _) = f.post(31, "3000", "1000", 100_000, false);
    let head = f.head();
    for (id, parameter, invalid_values) in [
        (
            "jet.round_amounts",
            "round_power",
            vec![-1, 31, i128::from(u32::MAX) + 1],
        ),
        (
            "jet.period_end_timing",
            "window_days",
            vec![-1, i128::from(u32::MAX) + 1],
        ),
    ] {
        let request = f.request(id, source);
        let certified = f.certify(&request);
        assert_eq!(
            f.book
                .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &certified.certificate)
                .unwrap()
                .unwrap(),
            certified.report,
            "valid native replay: {id}"
        );
        for value in invalid_values {
            let mut fresh_request = request.clone();
            fresh_request.parameters = fresh_request.parameters.set(parameter, value).unwrap();
            let usage = f
                .book
                .certify_procedure(
                    &f.cx(),
                    PRINCIPAL,
                    &cap(&["read", "produce"]),
                    &fresh_request,
                )
                .expect_err("a new invalid request is still a caller error");
            assert_eq!(usage.exit(), exit::USAGE, "new {id}: {value}");
            assert!(matches!(
                usage,
                BookError::Lantern(fa_lantern::LanternError::Parameter { name, .. })
                    if name == parameter
            ));

            let mut forged = certified.certificate.clone();
            assert_eq!(forged.report.parameters[0].0, parameter);
            forged.report.parameters[0].1 = value;
            // Repair every enclosing checksum: the rejection must come
            // from executing the retained parameters, not integrity framing.
            reseal(&mut forged);
            let decoded = ProcedureCertificate::decode(&forged.canonical_bytes().unwrap()).unwrap();
            let refusal = f
                .book
                .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &decoded)
                .expect("invalid retained parameters are a typed verification refusal")
                .unwrap_err();
            assert_eq!(refusal.exit, exit::VERIFICATION, "retained {id}: {value}");
            assert_eq!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
            assert!(refusal.message.contains(parameter));
            assert_eq!(f.head(), head, "neither path may publish");
        }
    }
}

#[test]
fn native_replay_classifies_missing_retained_roles_as_verification() {
    let mut f = Fixture::new(128);
    let (source, _) = f.post(1, "3000", "1020", 10_000, false);
    let before = f.head();
    // This real certificate supplies all six native populations without
    // requiring an account role. Keep its authenticated inputs unchanged.
    let mut original_request = f.request("jet.manual_vs_rule", source);
    original_request.effective_through = None;
    let original = f.certify(&original_request);
    assert_eq!(original.certificate.extended_inputs.len(), extended::COUNT);
    assert_eq!(
        f.book
            .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &original.certificate)
            .unwrap()
            .unwrap(),
        original.report
    );
    let mut old_suspense = None;
    for (id, version, role) in [
        ("jet.suspense_aging", 3, "suspense"),
        ("recon.lapping", 2, "receivable or payable"),
        ("recon.lapping", 3, "receivable or payable"),
        ("recon.lapping", 4, "receivable or payable"),
        ("graph.ponzi_motif", 1, "cash"),
        ("confirm.coverage", 2, "cash or receivable"),
    ] {
        let mut request = f.request(id, source);
        request.version = Some(version);
        // An older version is asked for with its own registered parameters.
        request.parameters = Params::for_version(id, Some(version)).unwrap();
        request.effective_through = None;
        let refused = f
            .book
            .certify_procedure(&f.cx(), PRINCIPAL, &cap(&["read", "produce"]), &request)
            .expect_err("a new request still needs its registered account role");
        assert_eq!(refused.exit(), exit::REFUSAL, "new {id}@{version}");
        assert!(matches!(
            refused,
            BookError::Lantern(fa_lantern::LanternError::RoleUnassigned {
                procedure,
                role: missing,
            }) if procedure == id && missing == role
        ));

        let row = fa_lantern::bind_version(id, version).unwrap();
        let mut forged = original.certificate.clone();
        forged.report.procedure = id.into();
        forged.report.version = version;
        forged.report.claim = row.claim;
        forged.report.evidence = row.evidence;
        forged.report.parameters = request.parameters.values();
        forged.report.inputs = request.build().unwrap().inputs();
        forged.report.findings.clear();
        forged.registry = registry_digest_for_run(id, version).unwrap();
        // Repair every public hash, retain the genuine native proofs, and
        // confirm that request reconstruction accepts the declared identity.
        reseal(&mut forged);
        let decoded = ProcedureCertificate::decode(&forged.canonical_bytes().unwrap()).unwrap();
        let reconstructed = decoded.request().unwrap();
        assert_eq!(reconstructed.version, Some(version));
        assert_eq!(reconstructed.effective_through, None);
        let refusal = f
            .book
            .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &decoded)
            .expect("missing retained roles are a typed verification refusal")
            .unwrap_err();
        assert_eq!(refusal.exit, exit::VERIFICATION, "retained {id}@{version}");
        assert_eq!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
        assert!(refusal.message.contains(role));
        assert_eq!(f.head(), before, "neither refusal may publish");
        if id == "jet.suspense_aging" {
            old_suspense = Some(decoded);
        }
    }

    f.assign_role("1020", "suspense");
    let after_role = f.head();
    let mut request = f.request("jet.suspense_aging", source);
    request.parameters = request.parameters.set("max_age_days", 10).unwrap();
    let positive = f.certify(&request);
    assert_eq!(positive.report.findings.len(), 1);
    assert_eq!(positive.report.findings[0].severity, Severity::High);
    assert_eq!(
        positive.report.findings[0].statistic,
        Statistic::count("age_days", 30, 1)
    );
    assert_eq!(
        positive.report.findings[0].cites,
        vec![Cite::Account(f.id("1020")), Cite::Entry(source)]
    );
    assert_eq!(
        f.book
            .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &positive.certificate)
            .unwrap()
            .unwrap(),
        positive.report
    );
    // A later role assignment does not repair a false historical claim.
    let refusal = f
        .book
        .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &old_suspense.unwrap())
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.exit, exit::VERIFICATION);
    assert_eq!(
        f.head(),
        after_role,
        "replay and certification are read-only"
    );
}

fn cutoff_request(f: &Fixture, procedure: &str, through: Option<u8>) -> ProcedureRequest {
    let mut request = ProcedureRequest::new(procedure, catalog::Inputs::default()).unwrap();
    request.known_at = Some(f.head());
    request.effective_through = through.map(day);
    request
}

#[test]
fn retained_registry_closures_match_the_published_baseline_and_replay_old_versions() {
    // Independently hashed the exact git objects at 383e7108d5755ad1eff6bbb9569c7c758be22f52.
    // Keep both the canonical closure and the pre-canonical raw-text contract.
    let hex = |digest: [u8; 32]| {
        digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    assert_eq!(
        hex(retained_registry_digest().unwrap()),
        "2665c0983ceae1dbfea287404ff767774d0eb66838ce6718a1ce714a29d02783"
    );
    assert_eq!(
        hex(retained_legacy_registry_digest().unwrap()),
        "ac6da88181fe324ea7298fb65566c5ec7f7ebb568ae1f49fbd977fe71cbd2bab"
    );
    let mut f = Fixture::new(126);
    f.post(31, "3000", "1000", 100_000, false);
    for id in ["jet.round_amounts", "jet.period_end_timing", "jet.weekend"] {
        let mut request = cutoff_request(&f, id, None);
        request.version = Some(1);
        let certified = f.certify(&request);
        for registry in [
            retained_registry_digest().unwrap(),
            retained_legacy_registry_digest().unwrap(),
        ] {
            let mut retained = certified.certificate.clone();
            retained.registry = registry;
            reseal(&mut retained);
            let replayed = f
                .book
                .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &retained)
                .unwrap()
                .unwrap();
            assert_eq!(
                replayed, certified.report,
                "retained {id}@1 must not use the current algorithm"
            );
            if registry == retained_legacy_registry_digest().unwrap() {
                assert!(
                    retained.check_offline_profile().is_err(),
                    "raw-text closures remain native-only"
                );
            }
        }
    }
}

#[test]
fn portable_procedure_requires_the_exact_foundation_bound_by_both_closures() {
    let mut f = Fixture::new(156);
    f.post(31, "3000", "1000", 100_000, false);
    let mut request = cutoff_request(&f, "jet.round_amounts", None);
    request.version = Some(1);
    let current = f.certify(&request).certificate;
    let mut previous = current.clone();
    previous.registry = retained_registry_digest().unwrap();
    reseal(&mut previous);
    assert_ne!(current.registry, previous.registry);
    let mut unrelated = f
        .certify(&cutoff_request(&f, "jet.weekend", None))
        .certificate;
    unrelated.registry = current.registry;
    reseal(&mut unrelated);
    assert!(unrelated.request().is_err());
    assert!(unrelated.check_offline_profile().is_err());
    let current_docs = crate::certificate::offline_report_registries(
        current.source_certificate(),
        &f.book.context().units,
    )
    .unwrap();
    let mut previous_docs = current_docs.clone();
    previous_docs[3].1 = fa_registry::toml::parse(published_foundations()[0])
        .unwrap()
        .canonical_bytes();
    assert_ne!(current_docs[3], previous_docs[3]);
    for (certificate, matching, wrong) in [
        (&current, &current_docs, &previous_docs),
        (&previous, &previous_docs, &current_docs),
    ] {
        let exported = certificate
            .offline_registry_documents(matching.clone())
            .unwrap();
        assert_eq!(&exported[..4], matching);
        assert_eq!(exported[4].1, retained_registry_document().unwrap());
        let refusal = certificate
            .offline_registry_documents(wrong.clone())
            .unwrap_err();
        assert!(refusal.message.contains("different foundation registries"));
    }
    // The pre-kiting algorithm inventory was never issued against the new foundation.
    let mixed = canonical_procedure_closure(
        &pre_kiting_registry_document().unwrap().canonical_bytes(),
        PROCEDURE_REGISTRIES[1].1,
    )
    .unwrap();
    assert_eq!(registry_versions(&mixed).unwrap(), None);
}

#[test]
fn intermediate_foundations_admit_only_the_legacy_profiles_their_producers_issued() {
    // Both 68bae145 and 38901d0e shipped exactly these six explicit version
    // branches plus the then-current kiting catalog, covered by the kiting test.
    let issued = [
        retained_registry_document().unwrap(),
        layering_v2_registry_document(false).unwrap(),
        legacy_lookback_registry_document().unwrap(),
        pre_lapping_registry_document().unwrap().canonical_bytes(),
        pre_lapping_metering_registry_document()
            .unwrap()
            .canonical_bytes(),
        pre_solvency_registry_document().unwrap().canonical_bytes(),
    ];
    for foundation in &published_foundations()[1..] {
        for document in &issued {
            let registry = canonical_procedure_closure(document, foundation).unwrap();
            assert!(registry_versions(&registry).unwrap().is_some());
            assert_eq!(
                canonical_registry_document(&registry).unwrap().as_ref(),
                Some(document)
            );
        }
        for document in [
            layering_v2_registry_document(true).unwrap(),
            pre_kiting_registry_document().unwrap().canonical_bytes(),
        ] {
            let mixed = canonical_procedure_closure(&document, foundation).unwrap();
            assert_eq!(registry_versions(&mixed).unwrap(), None);
            assert_eq!(canonical_registry_document(&mixed).unwrap(), None);
        }
        let raw = raw_procedure_closure(&pre_solvency_registry_text().unwrap(), foundation);
        assert_eq!(registry_versions(&raw).unwrap(), None);
    }
}

#[test]
fn certificates_issued_on_the_relation_index_foundation_outlive_its_upgrade() {
    // Printed by builds while 1f854205 was the current pin: the first one at
    // 3dd08e06, the others at dccfe82c, whose procedure registry still held
    // payroll.ghost v2 and graph.ponzi_motif v1.
    let issued = [
        (
            current_procedure_document().unwrap(),
            "bfeec2e8f13cdd22416ad2249983d35d6e82b000ef0eaf429847abbc386d0325",
        ),
        (
            pre_payroll_ghost_registry_document()
                .unwrap()
                .canonical_bytes(),
            "9b743e85c56909cb4bb63962ba2ce6d53b19f0ef601c133d3e6fe44c59e68569",
        ),
        (
            pre_weekend_holiday_registry_document()
                .unwrap()
                .canonical_bytes(),
            "51ff7991d08ef8c0acc4c499ee051bdd1f461a97b6e19113c3b99a7fc5db2473",
        ),
        (
            pre_order_registry_document().unwrap().canonical_bytes(),
            "52905cb1ef14d965e2b85de6b4cc08334055345a797a2ae642ad3a1635c469e3",
        ),
        (
            pre_intercompany_registry_document().unwrap(),
            "08e5a0b74c0f1725acaa033195f272ac8eb4aa0ba1c1d2c7be6598295a9001ee",
        ),
        (
            retained_registry_document().unwrap(),
            "0b0dadae3580d990fca70a42f8e1deb9499f509892eef7d9b0ff20d1916d150e",
        ),
    ];
    let mut f = Fixture::new(127);
    f.post(31, "3000", "1000", 100_000, false);
    let v2 = f.certify(&cutoff_request(&f, "jet.round_amounts", None));
    let mut request = cutoff_request(&f, "jet.round_amounts", None);
    request.version = Some(1);
    let v1 = f.certify(&request);
    let weekend = f.certify(&cutoff_request(&f, "jet.weekend", None));
    for (index, (document, commitment)) in issued.iter().enumerate() {
        let registry =
            canonical_procedure_closure(document, RETAINED_RELATION_INDEX_FOUNDATION).unwrap();
        assert_eq!(fgdb_crypto::Digest(registry).to_hex(), *commitment);
        assert_eq!(
            canonical_registry_document(&registry).unwrap().as_ref(),
            Some(document)
        );
        assert_ne!(registry, registry_digest().unwrap(), "inventory {index}");
        assert_eq!(declares_intercompany_v3(&registry).unwrap(), index <= 3);
        assert_eq!(declares_kiting(&registry).unwrap(), index <= 4);
        let portable_v1 = index == 5;
        for (certified, admitted) in [(&v2, !portable_v1), (&v1, portable_v1)] {
            let mut retained = certified.certificate.clone();
            retained.registry = registry;
            reseal(&mut retained);
            let decoded =
                ProcedureCertificate::decode(&retained.canonical_bytes().unwrap()).unwrap();
            let replayed = f
                .book
                .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &decoded)
                .unwrap();
            assert_eq!(decoded.check_offline_profile().is_ok(), admitted);
            if admitted {
                assert_eq!(replayed.unwrap(), certified.report, "inventory {index}");
            } else {
                assert_eq!(
                    replayed.unwrap_err().code,
                    crate::certificate::code::CERTIFICATE_INVALID
                );
            }
        }
        // The portable JET v1 inventory certifies its own two procedures only.
        let mut other = weekend.certificate.clone();
        other.registry = registry;
        reseal(&mut other);
        assert_eq!(other.request().is_ok(), !portable_v1);
        assert_eq!(other.check_offline_profile().is_ok(), !portable_v1);
    }
    // No build on this foundation issued an older inventory or a raw closure.
    for document in [
        pre_kiting_registry_document().unwrap().canonical_bytes(),
        pre_solvency_registry_document().unwrap().canonical_bytes(),
        pre_lapping_metering_registry_document()
            .unwrap()
            .canonical_bytes(),
        pre_lapping_registry_document().unwrap().canonical_bytes(),
        legacy_lookback_registry_document().unwrap(),
        layering_v2_registry_document(false).unwrap(),
        layering_v2_registry_document(true).unwrap(),
    ] {
        let mixed =
            canonical_procedure_closure(&document, RETAINED_RELATION_INDEX_FOUNDATION).unwrap();
        assert_eq!(registry_versions(&mixed).unwrap(), None);
        assert_eq!(canonical_registry_document(&mixed).unwrap(), None);
    }
    for text in [
        PROCEDURE_REGISTRIES[0].1,
        pre_order_registry_text().unwrap(),
        pre_intercompany_registry_text().unwrap(),
    ] {
        let raw = raw_procedure_closure(text, RETAINED_RELATION_INDEX_FOUNDATION);
        assert_eq!(registry_versions(&raw).unwrap(), None);
    }
}

#[test]
fn effective_cutoffs_replay_before_reversal_liveness_at_the_original_known_at() {
    for (seed, id) in [(122, "jet.round_amounts"), (123, "jet.period_end_timing")] {
        let mut f = Fixture::new(seed);
        let (original, _) = f.post(29, "3000", "1000", 100_000, false);
        let (future, _) = f.post(31, "3000", "1000", 200_000, false);
        let historical = f.certify(&cutoff_request(&f, id, Some(29)));
        let historical_at = f.head();
        let reversal = reverse(&mut f, original, b"cutoff-reversal", 30);
        reverse(&mut f, reversal, b"cutoff-restoration", 31);
        let frontier = f.head();
        let runs: Vec<_> = [(28, 0), (29, 1), (30, 0), (31, 2)]
            .into_iter()
            .map(|(through, expected)| {
                (
                    through,
                    expected,
                    f.certify(&cutoff_request(&f, id, Some(through))),
                )
            })
            .collect();
        let mut legacy_request = cutoff_request(&f, id, None);
        legacy_request.version = Some(1);
        let legacy = f.certify(&legacy_request);
        assert_eq!(legacy.report.version, 1);
        assert_eq!(legacy.report.work.entries, 2);
        assert!(
            legacy
                .report
                .findings
                .iter()
                .all(|finding| finding.version == 1)
        );
        assert!(matches!(
            f.book.procedure_certificate_status(&f.cx(), PRINCIPAL, &cap(&["read"]), &legacy.certificate)
                .unwrap().unwrap(),
            ProcedureCertificateStatus::Current { checked_at } if checked_at == frontier
        ));

        // A subsequently recorded backdated entry and the later reversals are
        // in the signed checkpoint, but cannot enter an earlier known-at view.
        f.post(29, "3000", "1000", 300_000, false);
        let key = f.book.checkpoint_public_key();
        let produced = produce(&mut f, &historical.certificate);
        let verified = verify(&produced, &historical.certificate, key);
        assert_eq!(verified.known_at, historical_at.0);
        assert!(verified.checkpoint.checkpoint.through_seq > frontier.0);
        assert_eq!(verified.procedure.as_ref().unwrap().live_entries, 1);
        assert_eq!(
            verified.procedure.as_ref().unwrap().findings[0].entry,
            Some(original.0)
        );

        let mut input_digests = BTreeSet::new();
        let population = runs[0].2.report.population;
        for (through, expected, certified) in runs {
            assert_eq!(certified.report.population, population);
            let native = f
                .book
                .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &certified.certificate)
                .unwrap()
                .unwrap();
            assert_eq!(native, certified.report);
            let produced = produce(&mut f, &certified.certificate);
            let verified = verify(&produced, &certified.certificate, key);
            assert_eq!(verified.known_at, frontier.0);
            assert_eq!(verified.effective_through, Some(day(through).0));
            let procedure = verified.procedure.unwrap();
            assert_eq!(procedure.version, 2);
            assert_eq!(procedure.effective_through, Some(day(through).0));
            assert_eq!(procedure.population, population);
            assert!(
                population > procedure.live_entries,
                "undated controls remain in the closure"
            );
            assert_eq!(procedure.live_entries, expected);
            assert_eq!(procedure.findings.len() as u64, expected);
            assert!(input_digests.insert(procedure.inputs_digest));
            if through == 29 {
                let command = fa_verify::cli::run(
                    &[
                        "report".into(),
                        "cutoff.fab".into(),
                        "--key".into(),
                        key.iter().map(|byte| format!("{byte:02x}")).collect(),
                        "--receipt".into(),
                        "cutoff.receipt".into(),
                        "--json".into(),
                    ],
                    &|path| match path {
                        "cutoff.fab" => Ok(produced.bundle.bytes.clone()),
                        "cutoff.receipt" => Ok(produced.receipt.clone()),
                        _ => Err(std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            "unexpected input",
                        )),
                    },
                );
                assert_eq!(command.exit, 0, "{}", command.stdout);
                assert!(
                    command
                        .stdout
                        .contains(&format!("\"effective_through\":{}", day(29).0))
                );
                assert!(command.stdout.contains("\"version\":2"));
            }
            if through == 31 {
                assert_eq!(
                    procedure
                        .findings
                        .iter()
                        .map(|finding| finding.entry.expect("entry-specific finding"))
                        .collect::<BTreeSet<_>>(),
                    BTreeSet::from([original.0, future.0]),
                );
            }
        }
        let produced = produce(&mut f, &legacy.certificate);
        let verified = verify(&produced, &legacy.certificate, key);
        assert_eq!(verified.effective_through, None);
        let procedure = verified.procedure.unwrap();
        assert_eq!(procedure.version, 1);
        assert_eq!(procedure.live_entries, 2);
        assert_eq!(decode_run(&verified.output).unwrap(), legacy.report);
    }
}

#[test]
fn repaired_effective_cutoff_outputs_cannot_hide_reversals_future_entries_or_controls() {
    for (seed, id) in [(124, "jet.round_amounts"), (125, "jet.period_end_timing")] {
        let mut f = Fixture::new(seed);
        let (original, _) = f.post(29, "3000", "1000", 100_000, false);
        let (future, _) = f.post(31, "3000", "1000", 200_000, false);
        reverse(&mut f, original, b"hostile-cutoff-reversal", 30);
        let certified = f.certify(&cutoff_request(&f, id, Some(29)));
        let later = f.certify(&cutoff_request(&f, id, Some(30)));
        assert_eq!(certified.report.findings.len(), 1);
        assert!(later.report.findings.is_empty());
        let produced = produce(&mut f, &certified.certificate);
        let key = f.book.checkpoint_public_key();
        verify(&produced, &certified.certificate, key);
        for variant in [
            "changed cutoff",
            "out-of-window reversal",
            "future entry omitted",
            "controls omitted",
        ] {
            let mut forged = certified.certificate.clone();
            match variant {
                "changed cutoff" => {
                    forged.report.coordinate.effective_through =
                        later.report.coordinate.effective_through;
                    forged.report.inputs_digest = later.report.inputs_digest;
                }
                "out-of-window reversal" => {
                    forged.report.findings = later.report.findings.clone();
                    forged.report.work = later.report.work;
                }
                _ => {
                    // Re-run the real producer over a deliberately incomplete
                    // population and repair every input/decision/output hash.
                    // The independent verifier still has the complete prefix.
                    let cx = f.cx();
                    forged.report = f
                        .book
                        .query(&cx, |db, book| {
                            let mut snapshot = Snapshot::read(
                                db,
                                &cx.query(),
                                book,
                                Some(certified.certificate.known_at()),
                                Some(day(29)),
                            )?;
                            snapshot.entries.retain(|entry| {
                                if variant == "future entry omitted" {
                                    entry.vid != future
                                } else {
                                    !entry.entry.proposal.legs.is_empty()
                                }
                            });
                            let mut inputs = Writer::new();
                            inputs.u64(snapshot.coordinate.known_at.0).opt(
                                snapshot.coordinate.effective_through.as_ref(),
                                |w, through| {
                                    w.i32(through.0);
                                },
                            );
                            inputs.list(&snapshot.entries, |w, entry| {
                                w.u128(entry.vid.0)
                                    .fixed(&entry.entry.entry_digest)
                                    .u64(entry.recorded_at.0);
                            });
                            snapshot.inputs_digest =
                                raw_digest(b"fa:lantern-inputs:v1", &inputs.finish().unwrap());
                            let method = catalog::build(
                                id,
                                Params::defaults(id)?,
                                catalog::Inputs::default(),
                            )?;
                            Ok(fa_lantern::run_over_metered(
                                &snapshot,
                                book,
                                method.as_ref(),
                                None,
                                Some(&cx.query()),
                            )?)
                        })
                        .unwrap();
                }
            }
            reseal(&mut forged);
            let bundle = replace_certificate(&produced.bundle.bytes, &forged);
            let error = verify_report_expected(&bundle, &[key], None, None, Some(forged.digest()))
                .expect_err(variant);
            assert_eq!(
                error.predicate, "procedure_recomputation",
                "{id} {variant}: {error}"
            );
        }
    }
}

#[test]
fn round_amounts_reconstructs_historical_native_units_liveness_and_exact_citations() {
    let mut f = Fixture::new(110);
    let (whole, _) = f.post(1, "3000", "1000", 100_000, false);
    f.post(2, "3000", "1000", 99_999, false);
    let partial = partial_round(&mut f, whole);
    let (reversed, _) = f.post(4, "3000", "1000", 200_000, false);
    reverse(&mut f, reversed, b"offline-reverse-round", 5);
    let (restored, _) = f.post(6, "3000", "1000", 300_000, false);
    let undo = reverse(&mut f, restored, b"offline-first-undo", 7);
    reverse(&mut f, undo, b"offline-undo-the-undo", 8);
    let jpy = UnitRegistry::embedded().unwrap().lookup("JPY").unwrap();
    let mut japanese = template(&f, whole, b"offline-jpy-round", 9);
    for leg in &mut japanese.legs {
        leg.amount = Amount::new(jpy, 1_000);
    }
    japanese.unit_totals = EntryPayload::fold_unit_totals(&japanese.legs).unwrap();
    let japanese = post(&mut f, japanese);
    let (later_effective, _) = f.post(20, "3000", "1000", 400_000, false);
    let mut pending = template(&f, whole, b"offline-pending-round", 10);
    pending.class = EntryClass::PENDING;
    pending.pending = Some(fa_model::Pending {
        timeout_ns: None,
        resolution_of: None,
        disposition: None,
    });
    let pending = post(&mut f, pending);
    let certified = f.certify(&round_request(&f, 3, None));
    let original_at = f.head();
    let (new_at_head, _) = f.post(1, "3000", "1000", 500_000, false);
    reverse(&mut f, whole, b"offline-later-undo", 21);
    let produced = produce(&mut f, &certified.certificate);
    let key = f.book.checkpoint_public_key();
    let verified = verify(&produced, &certified.certificate, key);
    assert_eq!(verified.known_at, original_at.0);
    assert!(verified.checkpoint.checkpoint.through_seq > original_at.0);
    let procedure = verified.procedure.as_ref().unwrap();
    assert_eq!(procedure.procedure, "jet.round_amounts");
    assert_eq!((procedure.live_entries, procedure.live_legs), (6, 13));
    assert_eq!(procedure.findings.len(), 5);
    assert!(
        verified.open_items.is_none(),
        "the nested source is not the exported analytical result"
    );
    let replayed = decode_run(&verified.output).unwrap();
    assert_eq!(replayed.coordinate.effective_through, None);
    assert_eq!(
        replayed.work,
        Work {
            entries: 6,
            legs: 13,
            comparisons: 0
        }
    );
    assert!(replayed.population > replayed.work.entries);
    assert_eq!(replayed.findings.len(), 5);
    for entry in [whole, restored, japanese, later_effective] {
        let finding = replayed
            .findings
            .iter()
            .find(|finding| finding.cites.first() == Some(&Cite::Entry(entry)))
            .unwrap();
        assert_eq!(finding.severity, Severity::Medium);
        assert_eq!(
            (finding.statistic.value, finding.statistic.population),
            (2, 13)
        );
        assert_eq!(
            finding.cites,
            vec![
                Cite::Entry(entry),
                Cite::Leg { entry, ordinal: 0 },
                Cite::Leg { entry, ordinal: 1 },
            ]
        );
    }
    let finding = replayed
        .findings
        .iter()
        .find(|finding| finding.cites.first() == Some(&Cite::Entry(partial)))
        .unwrap();
    assert_eq!(finding.severity, Severity::Low);
    assert_eq!(
        (finding.statistic.value, finding.statistic.population),
        (1, 13)
    );
    assert_eq!(
        finding.cites,
        vec![
            Cite::Entry(partial),
            Cite::Leg {
                entry: partial,
                ordinal: 0
            }
        ]
    );
    for excluded in [reversed, undo, pending, new_at_head] {
        assert!(
            replayed
                .findings
                .iter()
                .all(|finding| { !finding.cites.contains(&Cite::Entry(excluded)) })
        );
    }
    let before = f.head();
    let cx = f.cx();
    let repeated = f
        .runtime
        .block_on(f.book.produce_procedure_report_bundle(
            &cx,
            PRINCIPAL,
            &cap(&["read", "produce"]),
            None,
            &certified.certificate,
        ))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(repeated.bundle.bytes, produced.bundle.bytes);
    assert_eq!(repeated.receipt, produced.receipt);
    assert_eq!(f.head(), before);
    let command = fa_verify::cli::run(
        &[
            "report".into(),
            "procedure.fab".into(),
            "--key".into(),
            key.iter().map(|byte| format!("{byte:02x}")).collect(),
            "--receipt".into(),
            "procedure.receipt".into(),
            "--json".into(),
        ],
        &|path| match path {
            "procedure.fab" => Ok(produced.bundle.bytes.clone()),
            "procedure.receipt" => Ok(produced.receipt.clone()),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "unexpected input",
            )),
        },
    );
    assert_eq!(command.exit, 0, "{}", command.stdout);
    assert!(command.stdout.contains("\"report_mode\":\"procedure\""));
    assert!(command.stdout.contains("\"check\":\"procedure_summary\""));
    assert_eq!(
        command
            .stdout
            .matches("\"check\":\"procedure_finding\"")
            .count(),
        5
    );
    assert!(
        !command
            .stdout
            .contains("\"check\":\"open_items_parameters\"")
    );
    assert!(!command.stdout.contains("\"check\":\"open_item\""));
}

#[test]
fn round_amounts_replays_nondefault_parameters_large_exact_values_and_empty_findings() {
    let mut f = Fixture::new(111);
    let empty = f.certify(&round_request(&f, 3, None));
    let produced = produce(&mut f, &empty.certificate);
    let empty = decode_run(
        &verify(
            &produced,
            &empty.certificate,
            f.book.checkpoint_public_key(),
        )
        .output,
    )
    .unwrap();
    assert!(empty.findings.is_empty());
    assert_eq!(empty.work, Work::default());
    assert!(
        empty.population > 0,
        "schema controls remain in the recorded population"
    );

    let (whole, _) = f.post(1, "3000", "1000", 9_007_199_254_800_000, false);
    f.post(2, "3000", "1000", 9_007_199_254_800_001, false);
    let (small, _) = f.post(3, "3000", "1000", 100, false);
    for (power, expected) in [(0, vec![whole, small]), (3, vec![whole]), (30, vec![])] {
        let certified = f.certify(&round_request(&f, power, None));
        let produced = produce(&mut f, &certified.certificate);
        let replayed = decode_run(
            &verify(
                &produced,
                &certified.certificate,
                f.book.checkpoint_public_key(),
            )
            .output,
        )
        .unwrap();
        let observed: BTreeSet<_> = replayed
            .findings
            .iter()
            .map(|finding| {
                let Cite::Entry(vid) = &finding.cites[0] else {
                    panic!("entry citation first")
                };
                *vid
            })
            .collect();
        assert_eq!(observed, expected.into_iter().collect());
        assert_eq!(
            replayed.work,
            Work {
                entries: 3,
                legs: 6,
                comparisons: 0
            }
        );
        assert_eq!(replayed.parameters, vec![("round_power".into(), power)]);
    }
}

#[test]
fn repaired_round_amount_outputs_cannot_fabricate_findings_population_work_or_decisions() {
    let mut f = Fixture::new(112);
    let (whole, _) = f.post(1, "3000", "1000", 100_000, false);
    let (nonround, _) = f.post(2, "3000", "1000", 99_999, false);
    partial_round(&mut f, whole);
    let certified = f.certify(&round_request(&f, 3, None));
    let produced = produce(&mut f, &certified.certificate);
    let key = f.book.checkpoint_public_key();
    verify(&produced, &certified.certificate, key);
    for variant in [
        "omitted finding",
        "false positive",
        "round leg count",
        "missing citation",
        "wrong ordinal",
        "wrong severity",
        "finding population",
        "snapshot population",
        "entry work",
        "leg work",
        "comparison work",
        "narrative",
        "parameters",
        "snapshot digest",
        "decision population",
        "decision choice",
    ] {
        let mut forged = certified.certificate.clone();
        let run = &mut forged.report;
        match variant {
            "omitted finding" => {
                run.findings.pop();
            }
            "false positive" => {
                run.findings[0].cites = vec![
                    Cite::Entry(nonround),
                    Cite::Leg {
                        entry: nonround,
                        ordinal: 0,
                    },
                    Cite::Leg {
                        entry: nonround,
                        ordinal: 1,
                    },
                ];
            }
            "round leg count" => run.findings[0].statistic.value += 1,
            "missing citation" => {
                run.findings[0].cites.pop();
            }
            "wrong ordinal" => {
                run.findings[0].cites[1] = Cite::Leg {
                    entry: whole,
                    ordinal: 9,
                };
            }
            "wrong severity" => run.findings[0].severity = Severity::Low,
            "finding population" => run.findings[0].statistic.population += 1,
            "snapshot population" => run.population += 1,
            "entry work" => run.work.entries += 1,
            "leg work" => run.work.legs += 1,
            "comparison work" => run.work.comparisons += 1,
            "narrative" => run.findings[0].narrative.push_str(" invented observation"),
            "parameters" => run.parameters[0].1 = 4,
            "snapshot digest" => run.inputs_digest[0] ^= 1,
            "decision population" => {
                run.decision_card
                    .features
                    .iter_mut()
                    .find(|feature| feature.name == "population")
                    .unwrap()
                    .value += 1;
            }
            "decision choice" => {
                // An uncalibrated run has one candidate; claim another choice.
                run.decision_card.chosen.parameter += 1;
            }
            _ => unreachable!(),
        }
        reseal(&mut forged);
        let bundle = replace_certificate(&produced.bundle.bytes, &forged);
        // A fresh recipient pin deliberately accepts the attacker's repaired
        // outer digest. Do not pass the old receipt: it would mask replay bugs.
        let error = verify_report_expected(&bundle, &[key], None, None, Some(forged.digest()))
            .expect_err(variant);
        assert_eq!(
            error.predicate, "procedure_recomputation",
            "{variant}: {error}"
        );
    }
}

#[test]
fn round_amounts_requires_complete_signed_payloads_and_an_independent_outer_pin_or_receipt() {
    let mut f = Fixture::new(113);
    f.post(1, "3000", "1000", 100_000, false);
    let certified = f.certify(&round_request(&f, 3, None));
    let produced = produce(&mut f, &certified.certificate);
    let key = f.book.checkpoint_public_key();
    verify(&produced, &certified.certificate, key);
    assert!(
        verify_report_expected(
            &produced.bundle.bytes,
            &[key],
            None,
            None,
            Some(certified.certificate.digest()),
        )
        .is_ok(),
        "an independent outer pin can replace the detached receipt"
    );
    assert!(
        verify_report_expected(
            &produced.bundle.bytes,
            &[key],
            None,
            Some(&produced.receipt),
            None,
        )
        .is_ok(),
        "the trusted producer receipt can authenticate the exact closure"
    );
    for (trusted, receipt, pin) in [
        (
            vec![],
            Some(produced.receipt.as_slice()),
            Some(certified.certificate.digest()),
        ),
        (vec![key], None, None),
        (
            vec![key],
            Some(produced.receipt.as_slice()),
            Some(&certified.certificate.source.digest),
        ),
    ] {
        assert!(
            verify_report_expected(&produced.bundle.bytes, &trusted, None, receipt, pin,).is_err()
        );
    }
    let mut receipt = produced.receipt.clone();
    *receipt.last_mut().unwrap() ^= 1;
    assert!(
        verify_report_expected(
            &produced.bundle.bytes,
            &[key],
            None,
            Some(&receipt),
            Some(certified.certificate.digest()),
        )
        .is_err(),
        "a supplied invalid signature cannot be ignored because the pin matches"
    );

    let bytes = &produced.bundle.bytes;
    let mut r = Reader::new(bytes);
    r.bytes(64, "format").unwrap();
    r.u16("major").unwrap();
    r.u16("minor").unwrap();
    r.bytes(MAX_PROCEDURE_CERTIFICATE_BYTES, "certificate")
        .unwrap();
    r.bytes(MAX_PROCEDURE_CERTIFICATE_BYTES, "checkpoint")
        .unwrap();
    r.bytes(MAX_PROCEDURE_CERTIFICATE_BYTES, "prefix").unwrap();
    let count_offset = r.offset();
    let count = r.u32("records").unwrap();
    assert!(count > 0);
    r.u32("proposal length").unwrap();
    let first_record = r.bytes(MAX_PROCEDURE_CERTIFICATE_BYTES, "record").unwrap();
    assert!(!first_record.is_empty());
    let first_end = r.offset();
    let mut w = Writer::new();
    w.fixed(&bytes[..count_offset])
        .u32(count - 1)
        .fixed(&bytes[first_end..]);
    let omitted = w.finish().unwrap();
    assert!(
        verify_report_expected(
            &omitted,
            &[key],
            None,
            None,
            Some(certified.certificate.digest()),
        )
        .is_err(),
        "repairing the payload count must not hide an omitted authenticated record"
    );
    let mut altered = bytes.clone();
    altered[first_end - 1] ^= 1;
    assert!(
        verify_report_expected(
            &altered,
            &[key],
            None,
            None,
            Some(certified.certificate.digest()),
        )
        .is_err(),
        "a retained leaf must authenticate the disclosed record bytes"
    );
    for _ in 1..count {
        r.u32("proposal length").unwrap();
        r.bytes(MAX_PROCEDURE_CERTIFICATE_BYTES, "record").unwrap();
    }
    assert_eq!(r.u32("migration bodies").unwrap(), 0);
    let registry_offset = r.offset();
    assert_eq!(r.u32("registry count").unwrap(), 6);
    let mut registries = Vec::new();
    for _ in 0..6 {
        registries.push((
            r.str(64, "registry name").unwrap(),
            r.bytes(1024 * 1024, "registry document").unwrap(),
        ));
    }
    r.finish().unwrap();
    for variant in ["missing procedures", "missing policy", "reordered closure"] {
        let mut selected = registries.clone();
        match variant {
            "missing procedures" => {
                selected.remove(4);
            }
            "missing policy" => {
                selected.pop();
            }
            "reordered closure" => selected.swap(4, 5),
            _ => unreachable!(),
        }
        let mut w = Writer::new();
        w.fixed(&bytes[..registry_offset]);
        w.list(&selected, |w, (name, canonical)| {
            w.str(name).bytes(canonical);
        });
        let changed = w.finish().unwrap();
        let error = verify_report_expected(
            &changed,
            &[key],
            None,
            None,
            Some(certified.certificate.digest()),
        )
        .expect_err(variant);
        assert_eq!(error.predicate, "registry_closure", "{variant}: {error}");
    }
}

#[test]
fn round_amounts_offline_scope_is_explicit_and_production_authority_precedes_observation() {
    let mut f = Fixture::new(114);
    let (source, _) = f.post(1, "3000", "1000", 100_000, false);
    let ordinary = f.certify(&round_request(&f, 3, None)).certificate;
    let mut handles = ordinary.clone();
    handles
        .report
        .inputs
        .push(("account".into(), format!("{:032x}", f.id("1000").0)));
    reseal(&mut handles);
    let mut legacy_cutoff = ordinary.clone();
    legacy_cutoff.registry = retained_registry_digest().unwrap();
    legacy_cutoff.report.version = 1;
    legacy_cutoff.report.coordinate.effective_through = Some(day(5));
    for finding in &mut legacy_cutoff.report.findings {
        finding.version = 1;
    }
    reseal(&mut legacy_cutoff);
    let other = f
        .certify(&f.request("jet.self_approved", source))
        .certificate;
    let produced = produce(&mut f, &ordinary);
    let key = f.book.checkpoint_public_key();
    let cx = f.cx();
    let before = f.head();
    for unsupported in [&handles, &legacy_cutoff, &other] {
        let refused = f
            .runtime
            .block_on(f.book.produce_procedure_report_bundle(
                &cx,
                PRINCIPAL,
                &cap(&["read", "produce"]),
                None,
                unsupported,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code, fa_notary::code::SCOPE_UNSUPPORTED);
        assert_eq!(f.head(), before);
        let bundle = replace_certificate(&produced.bundle.bytes, unsupported);
        assert!(
            verify_report_expected(&bundle, &[key], None, None, Some(unsupported.digest()),)
                .is_err(),
            "an unsupported native procedure cannot masquerade as a supported offline one"
        );
    }
    for variant in ["version", "handles", "power above range", "negative power"] {
        let mut forged = ordinary.clone();
        match variant {
            "version" => {
                forged.report.version = 3;
                for finding in &mut forged.report.findings {
                    finding.version = 3;
                }
            }
            "handles" => forged
                .report
                .inputs
                .push(("account".into(), format!("{:032x}", f.id("1000").0))),
            "power above range" => forged.report.parameters[0].1 = 31,
            "negative power" => forged.report.parameters[0].1 = -1,
            _ => unreachable!(),
        }
        reseal(&mut forged);
        let bundle = replace_certificate(&produced.bundle.bytes, &forged);
        assert!(
            verify_report_expected(&bundle, &[key], None, None, Some(forged.digest())).is_err(),
            "{variant}"
        );
    }
    let mut damaged = ordinary.clone();
    damaged.digest[0] ^= 1;
    for (capability, expected_code) in [
        (cap(&["read"]), "FA-REF-011"),
        (cap(&["produce"]), "FA-REF-011"),
        (
            cap(&["read", "produce"]).for_accounts(&["1000"]).unwrap(),
            "FA-REF-011",
        ),
        (
            cap(&["read", "produce"]).known_at_most(ordinary.known_at()),
            "FA-REF-011",
        ),
        // Expiry has its own registered refusal; it must still precede
        // certificate replay and checkpoint selection, including bad inputs.
        (cap(&["read", "produce"]).expiring_at(before), "FA-REF-014"),
    ] {
        for certificate in [&ordinary, &damaged] {
            for state in [None, Some(Oid([0xff; 32]))] {
                let refusal = f
                    .runtime
                    .block_on(f.book.produce_procedure_report_bundle(
                        &cx,
                        PRINCIPAL,
                        &capability,
                        state,
                        certificate,
                    ))
                    .unwrap()
                    .unwrap_err();
                assert_eq!((refusal.code, refusal.exit), (expected_code, exit::SAFETY));
                assert_eq!(f.head(), before);
            }
        }
    }
}

#[test]
fn round_amounts_large_population_replays_the_calibrated_decision_branch() {
    let mut f = Fixture::new(115);
    for index in 0..100 {
        f.post(
            1,
            "3000",
            "1000",
            if index == 0 { 100_000 } else { 99_999 },
            false,
        );
    }
    let certified = f.certify(&round_request(&f, 3, None));
    let produced = produce(&mut f, &certified.certificate);
    let result = verify(
        &produced,
        &certified.certificate,
        f.book.checkpoint_public_key(),
    );
    let replayed = decode_run(&result.output).unwrap();
    assert!(replayed.population >= 100);
    assert_eq!(replayed.findings.len(), 1);
    assert_eq!(
        replayed.work,
        Work {
            entries: 100,
            legs: 200,
            comparisons: 0
        }
    );
    assert_eq!(replayed.decision_card.chosen.action, "registry_default");
    assert_eq!(
        replayed.decision_card.reason,
        fa_policy::DecisionReason::Uncalibrated
    );
    assert_eq!(replayed.decision_card.chosen.parameter, 0);
}

/// A corrected book exports its procedures though no later entry refers to
/// the correction (fa-trhi): the verifier names the Replacement by its signed
/// target, as the book stores it. An earlier certificate still replays
/// without the correction.
#[test]
fn a_corrected_book_exports_its_procedures_without_a_later_reference() {
    let mut f = Fixture::new(116);
    let (source, _) = f.post(1, "3000", "1000", 100_000, false);
    let original = f.certify(&round_request(&f, 3, None)).certificate;
    let undo = reversal(&f, source, b"offline-replacement-undo", 2);
    let mut replacement = template(&f, source, b"offline-corrected-round", 2);
    replacement.class = EntryClass::REPLACEMENT;
    replacement.supersession = vec![fa_model::Supersession {
        target: undo.supersession[0].target,
        kind: fa_model::SupersessionKind::Replaces,
        reason_code: 1,
    }];
    for leg in &mut replacement.legs {
        leg.amount.mantissa = 200_000;
    }
    replacement.unit_totals = EntryPayload::fold_unit_totals(&replacement.legs).unwrap();
    let request = |proposal| PostRequest {
        proposal,
        approvals: Vec::new(),
        plan_certificate: None,
        capability: cap(&["post"]),
    };
    let cx = f.cx();
    let (_, corrected) = f
        .runtime
        .block_on(
            f.book
                .post_replacement_pair(&cx, request(undo), request(replacement)),
        )
        .unwrap()
        .unwrap();
    let current = f.certify(&round_request(&f, 3, None)).certificate;
    assert!(
        current.report.findings.iter().any(|finding| {
            finding
                .cites
                .contains(&Cite::Entry(corrected.entry_ref().vid))
        }),
        "the producer can still run this native procedure in its original book"
    );
    // A later replacement is outside the earlier certificate's selected
    // history even though its leaf is disclosed in the complete checkpoint.
    let produced = produce(&mut f, &original);
    let key = f.book.checkpoint_public_key();
    let verified = verify(&produced, &original, key);
    let replayed = decode_run(&verified.output).unwrap();
    assert_eq!(replayed.findings.len(), 1);
    assert!(replayed.findings[0].cites.contains(&Cite::Entry(source)));
    // The current certificate exports, and its recipient finds the correction
    // under the identity the book gives it.
    let exported = produce(&mut f, &current);
    let verified = verify(&exported, &current, key);
    let replayed = decode_run(&verified.output).unwrap();
    assert!(
        replayed.findings.iter().any(|finding| finding
            .cites
            .contains(&Cite::Entry(corrected.entry_ref().vid))),
        "the recipient's replay cites the correction"
    );
    // The earlier certificate's bundle covers the correction as well, so an
    // outer pin of the current certificate verifies against it.
    let bundle = replace_certificate(&produced.bundle.bytes, &current);
    let pinned = verify_report_expected(&bundle, &[key], None, None, Some(current.digest()))
        .expect("the earlier bundle's prefix holds the whole current population");
    assert_eq!(pinned.output, current.output());
}

#[test]
fn corrected_and_paid_procedures_resolve_identity_at_known_at_before_filtering_dates() {
    let mut f = Fixture::new(121);
    let (original, _) = f.post(27, "3000", "1000", 100_000, false);
    let (_, corrected) = replace(&mut f, original, b"offline-paid-pair", 28, 29, 200_000);
    let unresolved: Vec<_> = ["jet.round_amounts", "jet.period_end_timing"]
        .into_iter()
        .map(|id| f.certify(&cutoff_request(&f, id, Some(29))).certificate)
        .collect();
    let payment = pay_corrected(&mut f, corrected);
    let frontier = f.head();
    let cases: Vec<_> = ["jet.round_amounts", "jet.period_end_timing"]
        .into_iter()
        .flat_map(|id| {
            [27, 28, 29, 30]
                .into_iter()
                .map(|through| {
                    (
                        id,
                        through,
                        f.certify(&cutoff_request(&f, id, Some(through))),
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect();
    let versions: Vec<_> = ["jet.round_amounts", "jet.period_end_timing"]
        .into_iter()
        .flat_map(|id| {
            [1, 2]
                .into_iter()
                .map(|version| {
                    let mut request = cutoff_request(&f, id, None);
                    request.version = Some(version);
                    f.certify(&request)
                })
                .collect::<Vec<_>>()
        })
        .collect();
    let key = f.book.checkpoint_public_key();
    for (id, through, certified) in cases {
        let produced = produce(&mut f, &certified.certificate);
        let result = verify(&produced, &certified.certificate, key);
        let procedure = result.procedure.as_ref().unwrap();
        assert_eq!(result.known_at, frontier.0);
        assert_eq!(
            procedure.live_entries,
            match through {
                28 => 0,
                30 => 2,
                _ => 1,
            }
        );
        let expected = match (id, through) {
            ("jet.round_amounts", 27) => vec![original.0],
            (_, 29) | ("jet.round_amounts", 30) => vec![corrected.0],
            ("jet.period_end_timing", 30) => vec![corrected.0, payment.0],
            _ => Vec::new(),
        };
        assert_eq!(
            procedure
                .findings
                .iter()
                .map(|finding| finding.entry.expect("entry-specific finding"))
                .collect::<BTreeSet<_>>(),
            expected.into_iter().collect()
        );
        if through == 29 {
            // The later payment's day-30 monetary effects remain outside this
            // inclusive cutoff; the correction is named by its target.
            assert_eq!(procedure.findings[0].entry, Some(corrected.0));
            // A certificate taken before the payment exports as well, and its
            // recipient names the correction the same way (fa-trhi).
            let historical = unresolved
                .iter()
                .find(|cert| cert.report.procedure == id)
                .unwrap();
            let exported = produce(&mut f, historical);
            let replayed = verify(&exported, historical, key);
            assert_eq!(
                replayed
                    .procedure
                    .as_ref()
                    .unwrap()
                    .findings
                    .iter()
                    .map(|finding| finding.entry)
                    .collect::<Vec<_>>(),
                [Some(corrected.0)],
                "{id}"
            );
            for repaired_output in [false, true] {
                let mut forged = historical.clone();
                if repaired_output {
                    forged.report.findings.clear();
                    forged.report.work = Work::default();
                    reseal(&mut forged);
                }
                let bundle = replace_certificate(&produced.bundle.bytes, &forged);
                let checked =
                    verify_report_expected(&bundle, &[key], None, None, Some(forged.digest()));
                if repaired_output {
                    // Findings the population does not give are still refused
                    // by the verifier's own replay of the procedure.
                    let error = checked.unwrap_err();
                    assert_eq!(
                        error.predicate, "procedure_recomputation",
                        "{id}, repaired: {error}"
                    );
                } else {
                    assert_eq!(checked.unwrap().output, forged.output(), "{id}");
                }
            }
        }
    }
    for certified in versions {
        let produced = produce(&mut f, &certified.certificate);
        let result = verify(&produced, &certified.certificate, key);
        assert_eq!(
            result.procedure.as_ref().unwrap().version,
            certified.report.version
        );
        assert_eq!(result.procedure.as_ref().unwrap().live_entries, 2);
    }
}

#[test]
fn corrected_procedures_replay_reversal_restoration_and_reject_rehashed_aliases() {
    let mut f = Fixture::new(122);
    let (original, _) = f.post(27, "3000", "1000", 100_000, false);
    let (paired_undo, corrected) =
        replace(&mut f, original, b"offline-restored-pair", 28, 29, 200_000);
    reverse(&mut f, paired_undo, b"offline-revive-original", 29);
    let undo_corrected = reverse(&mut f, corrected, b"offline-reverse-correction", 30);
    let historical: Vec<_> = ["jet.round_amounts", "jet.period_end_timing"]
        .into_iter()
        .map(|id| f.certify(&cutoff_request(&f, id, Some(31))))
        .collect();
    reverse(&mut f, undo_corrected, b"offline-restore-correction", 31);
    let cases: Vec<_> = ["jet.round_amounts", "jet.period_end_timing"]
        .into_iter()
        .flat_map(|id| {
            [27, 28, 29, 30, 31]
                .into_iter()
                .map(|through| {
                    (
                        id,
                        through,
                        f.certify(&cutoff_request(&f, id, Some(through))),
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect();
    let key = f.book.checkpoint_public_key();
    for certified in historical {
        let produced = produce(&mut f, &certified.certificate);
        let result = verify(&produced, &certified.certificate, key);
        let procedure = result.procedure.as_ref().unwrap();
        assert_eq!(procedure.live_entries, 1);
        let expected = if procedure.procedure == "jet.round_amounts" {
            vec![original.0]
        } else {
            Vec::new()
        };
        assert_eq!(
            procedure
                .findings
                .iter()
                .map(|finding| finding.entry.expect("entry-specific finding"))
                .collect::<Vec<_>>(),
            expected
        );
    }
    for (id, through, certified) in cases {
        let produced = produce(&mut f, &certified.certificate);
        let result = verify(&produced, &certified.certificate, key);
        let procedure = result.procedure.as_ref().unwrap();
        assert_eq!(procedure.live_entries, u64::from(through != 28));
        let expected = match (id, through) {
            (_, 29 | 31) => vec![corrected.0],
            ("jet.round_amounts", 27 | 30) => vec![original.0],
            _ => Vec::new(),
        };
        assert_eq!(
            procedure
                .findings
                .iter()
                .map(|finding| finding.entry.expect("entry-specific finding"))
                .collect::<Vec<_>>(),
            expected
        );
        if through != 31 {
            continue;
        }
        for variant in [
            "legacy alias",
            "missing paired reversal",
            "missing identity witness",
        ] {
            let mut forged = certified.certificate.clone();
            let cx = f.cx();
            forged.report = f
                .book
                .query(&cx, |db, book| {
                    let mut snapshot = Snapshot::read(
                        db,
                        &cx.query(),
                        book,
                        Some(certified.certificate.known_at()),
                        Some(day(31)),
                    )?;
                    match variant {
                        "legacy alias" => {
                            let target = snapshot
                                .entries
                                .iter_mut()
                                .find(|entry| entry.vid == corrected)
                                .unwrap();
                            target.vid = fa_model::entry_vid(
                                target.entry.proposal.book_id,
                                &target.entry.proposal.principal_ref.0.to_le_bytes(),
                                &target.entry.proposal.idempotency_key,
                            );
                        }
                        "missing paired reversal" => {
                            snapshot.entries.retain(|entry| entry.vid != paired_undo)
                        }
                        "missing identity witness" => {
                            snapshot.entries.retain(|entry| entry.vid != undo_corrected)
                        }
                        _ => unreachable!(),
                    }
                    snapshot.entries.sort_by_key(|entry| entry.vid);
                    let mut inputs = Writer::new();
                    inputs.u64(snapshot.coordinate.known_at.0).opt(
                        snapshot.coordinate.effective_through.as_ref(),
                        |w, through| {
                            w.i32(through.0);
                        },
                    );
                    inputs.list(&snapshot.entries, |w, entry| {
                        w.u128(entry.vid.0)
                            .fixed(&entry.entry.entry_digest)
                            .u64(entry.recorded_at.0);
                    });
                    snapshot.inputs_digest =
                        raw_digest(b"fa:lantern-inputs:v1", &inputs.finish().unwrap());
                    let method =
                        catalog::build(id, Params::defaults(id)?, catalog::Inputs::default())?;
                    Ok(fa_lantern::run_over_metered(
                        &snapshot,
                        book,
                        method.as_ref(),
                        None,
                        Some(&cx.query()),
                    )?)
                })
                .unwrap();
            reseal(&mut forged);
            let bundle = replace_certificate(&produced.bundle.bytes, &forged);
            let error = verify_report_expected(&bundle, &[key], None, None, Some(forged.digest()))
                .expect_err(variant);
            assert_eq!(
                error.predicate, "procedure_recomputation",
                "{id} {variant}: {error}"
            );
        }
    }
}

fn timing_request(f: &Fixture, window_days: i128) -> ProcedureRequest {
    let mut request =
        ProcedureRequest::new("jet.period_end_timing", catalog::Inputs::default()).unwrap();
    request.parameters = request.parameters.set("window_days", window_days).unwrap();
    request.known_at = Some(f.head());
    request
}

#[test]
fn period_end_timing_reconstructs_historical_periods_liveness_and_exact_citations() {
    let mut f = Fixture::new(117);
    let (outside, _) = f.post(28, "3000", "1000", 100_000, false);
    let (boundary, _) = f.post(29, "3000", "1000", 99_999, false);
    let (middle, _) = f.post(30, "3000", "1000", 200_000, false);
    let (last, _) = f.post(31, "3000", "1000", 300_000, false);
    let (reversed, _) = f.post(31, "3000", "1000", 400_000, false);
    reverse(&mut f, reversed, b"timing-reverse", 31);
    let (restored, _) = f.post(31, "3000", "1000", 500_000, false);
    let undo = reverse(&mut f, restored, b"timing-first-undo", 30);
    reverse(&mut f, undo, b"timing-undo-the-undo", 31);
    let mut pending = template(&f, outside, b"timing-pending", 31);
    pending.class = EntryClass::PENDING;
    pending.pending = Some(fa_model::Pending {
        timeout_ns: None,
        resolution_of: None,
        disposition: None,
    });
    let pending = post(&mut f, pending);
    let certified = f.certify(&timing_request(&f, 3));
    let original_at = f.head();
    let (later, _) = f.post(31, "3000", "1000", 600_000, false);
    reverse(&mut f, boundary, b"timing-later-reversal", 31);
    let produced = produce(&mut f, &certified.certificate);
    let key = f.book.checkpoint_public_key();
    let verified = verify(&produced, &certified.certificate, key);
    assert_eq!(verified.known_at, original_at.0);
    assert!(verified.checkpoint.checkpoint.through_seq > original_at.0);
    assert!(verified.open_items.is_none());
    let procedure = verified.procedure.as_ref().unwrap();
    assert_eq!(procedure.procedure, "jet.period_end_timing");
    assert_eq!(
        procedure.parameters,
        fa_verify::report::VerifiedProcedureParameters::PeriodEndTiming { window_days: 3 }
    );
    assert_eq!((procedure.live_entries, procedure.live_legs), (5, 0));
    let replayed = decode_run(&verified.output).unwrap();
    assert_eq!(replayed, certified.report);
    assert_eq!(replayed.evidence, "FA-EVID-L02");
    assert_eq!(replayed.parameters, vec![("window_days".into(), 3)]);
    assert_eq!(
        replayed.work,
        Work {
            entries: 5,
            legs: 0,
            comparisons: 0,
        }
    );
    assert_eq!(
        replayed
            .findings
            .iter()
            .map(|f| f.statistic.value)
            .collect::<Vec<_>>(),
        vec![2, 1, 0, 0]
    );
    for (entry, distance) in [(boundary, 2), (middle, 1), (last, 0), (restored, 0)] {
        let finding = replayed
            .findings
            .iter()
            .find(|finding| finding.cites.first() == Some(&Cite::Entry(entry)))
            .unwrap();
        assert_eq!(finding.severity, Severity::Low);
        assert_eq!(finding.statistic.name, "days_to_period_end");
        assert_eq!(
            (finding.statistic.value, finding.statistic.population),
            (distance, 5)
        );
        assert_eq!(
            finding.cites,
            vec![Cite::Entry(entry), Cite::Period("FY2026-P01".into())]
        );
        assert_eq!(
            finding.narrative,
            format!("effective {distance} day(s) before the period's last day (window 3)")
        );
    }
    for entry in [outside, reversed, undo, pending, later] {
        assert!(
            replayed
                .findings
                .iter()
                .all(|finding| !finding.cites.contains(&Cite::Entry(entry)))
        );
    }
    let command = fa_verify::cli::run(
        &[
            "report".into(),
            "timing.fab".into(),
            "--key".into(),
            key.iter().map(|byte| format!("{byte:02x}")).collect(),
            "--receipt".into(),
            "timing.receipt".into(),
            "--json".into(),
        ],
        &|path| match path {
            "timing.fab" => Ok(produced.bundle.bytes.clone()),
            "timing.receipt" => Ok(produced.receipt.clone()),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "unexpected input",
            )),
        },
    );
    assert_eq!(command.exit, 0, "{}", command.stdout);
    assert!(
        command
            .stdout
            .contains("\"procedure\":\"jet.period_end_timing\"")
    );
    assert!(command.stdout.contains("\"evidence\":\"FA-EVID-L02\""));
    assert!(command.stdout.contains("\"window_days\":3"));
    assert!(command.stdout.contains("\"period\":\"FY2026-P01\""));
    assert_eq!(
        command
            .stdout
            .matches("\"check\":\"procedure_finding\"")
            .count(),
        4
    );
    assert!(!command.stdout.contains("\"round_power\""));
    assert!(!command.stdout.contains("\"leg_ordinals\""));
}

#[test]
fn period_end_timing_replays_zero_nondefault_windows_and_empty_findings() {
    let mut f = Fixture::new(118);
    let empty = f.certify(&timing_request(&f, 3));
    let produced = produce(&mut f, &empty.certificate);
    let empty = decode_run(
        &verify(
            &produced,
            &empty.certificate,
            f.book.checkpoint_public_key(),
        )
        .output,
    )
    .unwrap();
    assert!(empty.findings.is_empty());
    assert_eq!(empty.work, Work::default());
    assert!(empty.population > 0);

    let (early, _) = f.post(1, "3000", "1000", 100, false);
    let (outside, _) = f.post(28, "3000", "1000", 99_999, false);
    let (boundary, _) = f.post(29, "3000", "1000", 200_000, false);
    let (last, _) = f.post(31, "3000", "1000", 300_000, false);
    for (window, expected) in [
        (0, vec![]),
        (1, vec![last]),
        (3, vec![boundary, last]),
        (i128::from(i32::MAX), vec![early, outside, boundary, last]),
        (
            i128::from(i32::MAX) + 1,
            vec![early, outside, boundary, last],
        ),
        (i128::from(u32::MAX), vec![early, outside, boundary, last]),
    ] {
        let certified = f.certify(&timing_request(&f, window));
        let produced = produce(&mut f, &certified.certificate);
        let replayed = decode_run(
            &verify(
                &produced,
                &certified.certificate,
                f.book.checkpoint_public_key(),
            )
            .output,
        )
        .unwrap();
        assert_eq!(replayed, certified.report);
        let observed: BTreeSet<_> = replayed
            .findings
            .iter()
            .map(|finding| {
                let Cite::Entry(vid) = &finding.cites[0] else {
                    panic!("entry citation first")
                };
                *vid
            })
            .collect();
        assert_eq!(observed, expected.into_iter().collect());
        assert_eq!(replayed.parameters, vec![("window_days".into(), window)]);
        assert_eq!(
            replayed.work,
            Work {
                entries: 4,
                legs: 0,
                comparisons: 0,
            }
        );
    }
}

#[test]
fn repaired_period_end_outputs_cannot_omit_or_forge_findings_periods_or_decisions() {
    let mut f = Fixture::new(119);
    let (outside, _) = f.post(28, "3000", "1000", 100_000, false);
    f.post(29, "3000", "1000", 99_999, false);
    f.post(31, "3000", "1000", 200_000, false);
    let certified = f.certify(&timing_request(&f, 3));
    let produced = produce(&mut f, &certified.certificate);
    let key = f.book.checkpoint_public_key();
    verify(&produced, &certified.certificate, key);
    for variant in [
        "omitted finding",
        "false positive",
        "distance",
        "period citation",
        "missing citation",
        "wrong severity",
        "finding population",
        "snapshot population",
        "entry work",
        "leg work",
        "comparison work",
        "narrative",
        "parameters",
        "snapshot digest",
        "decision population",
        "decision choice",
    ] {
        let mut forged = certified.certificate.clone();
        let run = &mut forged.report;
        match variant {
            "omitted finding" => {
                run.findings.pop();
            }
            "false positive" => run.findings[0].cites[0] = Cite::Entry(outside),
            "distance" => run.findings[0].statistic.value += 1,
            "period citation" => run.findings[0].cites[1] = Cite::Period("FY2026-P02".into()),
            "missing citation" => {
                run.findings[0].cites.pop();
            }
            "wrong severity" => run.findings[0].severity = Severity::Medium,
            "finding population" => run.findings[0].statistic.population += 1,
            "snapshot population" => run.population += 1,
            "entry work" => run.work.entries += 1,
            "leg work" => run.work.legs += 1,
            "comparison work" => run.work.comparisons += 1,
            "narrative" => run.findings[0].narrative.push_str(" invented observation"),
            "parameters" => run.parameters[0].1 = 4,
            "snapshot digest" => run.inputs_digest[0] ^= 1,
            "decision population" => {
                run.decision_card
                    .features
                    .iter_mut()
                    .find(|feature| feature.name == "population")
                    .unwrap()
                    .value += 1;
            }
            "decision choice" => {
                // An uncalibrated run has one candidate; claim another choice.
                run.decision_card.chosen.parameter += 1;
            }
            _ => unreachable!(),
        }
        reseal(&mut forged);
        let bundle = replace_certificate(&produced.bundle.bytes, &forged);
        // Repaired digests and a fresh outer pin must not replace replay.
        let error = verify_report_expected(&bundle, &[key], None, None, Some(forged.digest()))
            .expect_err(variant);
        assert_eq!(
            error.predicate, "procedure_recomputation",
            "{variant}: {error}"
        );
    }
    for variant in [
        "negative window",
        "altered legal window",
        "oversized window",
        "wrong parameter",
        "wrong evidence",
    ] {
        let mut forged = certified.certificate.clone();
        match variant {
            "negative window" => forged.report.parameters[0].1 = -1,
            // This original forgery is in the registered domain, but its
            // retained findings and decision card still describe window 3.
            "altered legal window" => forged.report.parameters[0].1 = i128::from(i32::MAX) + 1,
            "oversized window" => forged.report.parameters[0].1 = i128::from(u32::MAX) + 1,
            "wrong parameter" => forged.report.parameters[0].0 = "round_power".into(),
            "wrong evidence" => forged.report.evidence = "FA-EVID-L01".into(),
            _ => unreachable!(),
        }
        reseal(&mut forged);
        let bundle = replace_certificate(&produced.bundle.bytes, &forged);
        let checked = verify_report_expected(&bundle, &[key], None, None, Some(forged.digest()));
        assert!(checked.is_err(), "{variant}");
        if matches!(variant, "altered legal window" | "oversized window") {
            assert_eq!(
                checked.unwrap_err().predicate,
                if variant == "altered legal window" {
                    "procedure_recomputation"
                } else {
                    "procedure_profile"
                },
                "{variant}"
            );
        }
    }
}

#[test]
fn period_end_timing_requires_complete_signed_history_and_an_authenticated_closure() {
    let mut f = Fixture::new(120);
    f.post(31, "3000", "1000", 100_000, false);
    let certified = f.certify(&timing_request(&f, 3));
    let produced = produce(&mut f, &certified.certificate);
    let key = f.book.checkpoint_public_key();
    assert!(
        verify_report_expected(
            &produced.bundle.bytes,
            &[key],
            None,
            None,
            Some(certified.certificate.digest()),
        )
        .is_ok()
    );
    assert!(
        verify_report_expected(
            &produced.bundle.bytes,
            &[key],
            None,
            Some(&produced.receipt),
            None,
        )
        .is_ok()
    );
    assert!(verify_report_expected(&produced.bundle.bytes, &[key], None, None, None).is_err());
    assert!(
        verify_report_expected(
            &produced.bundle.bytes,
            &[],
            None,
            Some(&produced.receipt),
            Some(certified.certificate.digest()),
        )
        .is_err()
    );

    let bytes = &produced.bundle.bytes;
    let mut reader = Reader::new(bytes);
    reader.bytes(64, "format").unwrap();
    reader.u16("major").unwrap();
    reader.u16("minor").unwrap();
    reader
        .bytes(MAX_PROCEDURE_CERTIFICATE_BYTES, "certificate")
        .unwrap();
    reader
        .bytes(MAX_PROCEDURE_CERTIFICATE_BYTES, "checkpoint")
        .unwrap();
    reader
        .bytes(MAX_PROCEDURE_CERTIFICATE_BYTES, "prefix")
        .unwrap();
    let count_offset = reader.offset();
    let count = reader.u32("records").unwrap();
    assert!(count > 0);
    reader.u32("proposal length").unwrap();
    reader
        .bytes(MAX_PROCEDURE_CERTIFICATE_BYTES, "first record")
        .unwrap();
    let first_end = reader.offset();
    let mut writer = Writer::new();
    writer
        .fixed(&bytes[..count_offset])
        .u32(count - 1)
        .fixed(&bytes[first_end..]);
    let omitted = writer.finish().unwrap();
    let mut altered = bytes.clone();
    altered[first_end - 1] ^= 1;
    for changed in [omitted, altered] {
        assert!(
            verify_report_expected(
                &changed,
                &[key],
                None,
                None,
                Some(certified.certificate.digest()),
            )
            .is_err(),
            "period and posting facts must come from every authenticated record"
        );
    }
}

#[test]
fn period_end_timing_uses_each_authenticated_months_own_end_and_citation() {
    let mut f = Fixture::new(121);
    let (source, _) = f.post(1, "3000", "1000", 100_000, false);
    let cx = f.cx();
    f.runtime
        .block_on(f.book.transition_period(
            &cx,
            "FY2026-P02",
            PeriodTransition::Open,
            PRINCIPAL,
            1,
            b"timing-open-february",
            &cap(&["close"]),
        ))
        .unwrap()
        .unwrap();
    let mut expected = Vec::new();
    for date in [25, 26, 27, 28] {
        let mut proposal = template(&f, source, format!("timing-february-{date}").as_bytes(), 1);
        proposal.effective_date = DateDay::from_ymd(2026, 2, date).unwrap();
        let entry = post(&mut f, proposal);
        if date >= 26 {
            expected.push((entry, i128::from(28 - date)));
        }
    }
    let certified = f.certify(&timing_request(&f, 3));
    let produced = produce(&mut f, &certified.certificate);
    let replayed = decode_run(
        &verify(
            &produced,
            &certified.certificate,
            f.book.checkpoint_public_key(),
        )
        .output,
    )
    .unwrap();
    assert_eq!(replayed, certified.report);
    assert_eq!(replayed.work.entries, 5);
    assert_eq!(replayed.findings.len(), expected.len());
    for (entry, distance) in expected {
        let finding = replayed
            .findings
            .iter()
            .find(|finding| finding.cites.first() == Some(&Cite::Entry(entry)))
            .unwrap();
        assert_eq!(finding.statistic.value, distance);
        assert_eq!(finding.statistic.population, 5);
        assert_eq!(
            finding.cites,
            vec![Cite::Entry(entry), Cite::Period("FY2026-P02".into())]
        );
    }
}

fn post_closing_request(f: &Fixture) -> ProcedureRequest {
    let mut request =
        ProcedureRequest::new("jet.post_closing", catalog::Inputs::default()).unwrap();
    request.known_at = Some(f.head());
    request
}

fn post_closing_transition(
    f: &mut Fixture,
    period: &str,
    transition: PeriodTransition,
    key: &[u8],
) -> CommitSeq {
    let cx = f.cx();
    let recorded = if matches!(transition, PeriodTransition::Reopen { .. }) {
        let plan = f
            .book
            .plan_transition(&cx, period, transition, PRINCIPAL, 1, key)
            .unwrap()
            .unwrap();
        let digest = f.book.plan_digest(&plan).unwrap().unwrap();
        let approval = f
            .runtime
            .block_on(f.book.approve_with_key(
                &cx,
                Capability::embedded(VId(74), &["approve"]).unwrap(),
                digest,
            ))
            .unwrap()
            .unwrap()
            .approval();
        f.runtime
            .block_on(f.book.transition_planned(
                &cx,
                &plan,
                transition,
                &cap(&["reopen"]),
                &[approval],
            ))
            .unwrap()
            .unwrap()
    } else {
        f.runtime
            .block_on(f.book.transition_period(
                &cx,
                period,
                transition,
                PRINCIPAL,
                1,
                key,
                &cap(&["close"]),
            ))
            .unwrap()
            .unwrap()
    };
    recorded.recorded_at
}

#[test]
fn post_closing_replays_first_close_reopening_reversals_and_historical_selection() {
    let mut f = Fixture::new(124);
    let (before_close, _) = f.post(20, "3000", "1000", 100_000, false);
    let before = f.certify(&post_closing_request(&f)).certificate;
    let first_close = post_closing_transition(
        &mut f,
        "FY2026-P01",
        PeriodTransition::SoftClose,
        b"post-closing-first",
    );
    post_closing_transition(
        &mut f,
        "FY2026-P01",
        PeriodTransition::Reopen {
            to: fa_time::PeriodState::Open,
        },
        b"post-closing-reopen",
    );
    // An earlier effective date does not erase the later recorded timing.
    let (selected, _) = f.post(2, "3000", "1000", 200_000, false);
    let (reversed, _) = f.post(3, "3000", "1000", 300_000, false);
    reverse(&mut f, reversed, b"post-closing-undo", 4);
    let (restored, _) = f.post(5, "3000", "1000", 400_000, false);
    let undo = reverse(&mut f, restored, b"post-closing-first-undo", 6);
    reverse(&mut f, undo, b"post-closing-undo-the-undo", 7);
    post_closing_transition(
        &mut f,
        "FY2026-P02",
        PeriodTransition::Open,
        b"post-closing-open-february",
    );
    let mut february = template(&f, before_close, b"post-closing-february", 1);
    february.effective_date = DateDay::from_ymd(2026, 2, 1).unwrap();
    let february = post(&mut f, february);
    let historical = f.certify(&post_closing_request(&f)).certificate;
    reverse(&mut f, selected, b"post-closing-later-undo", 8);
    post_closing_transition(
        &mut f,
        "FY2026-P01",
        PeriodTransition::SoftClose,
        b"post-closing-second",
    );
    post_closing_transition(
        &mut f,
        "FY2026-P01",
        PeriodTransition::Close,
        b"post-closing-final",
    );
    let current = f.certify(&post_closing_request(&f)).certificate;
    let key = f.book.checkpoint_public_key();
    for (certificate, expected, population, comparisons) in [
        (&before, vec![], 1, 1),
        (&historical, vec![selected, restored], 4, 3),
        (&current, vec![restored], 3, 3),
    ] {
        let produced = produce(&mut f, certificate);
        let verified = verify(&produced, certificate, key);
        let independent = verified.procedure.as_ref().unwrap();
        assert_eq!(independent.procedure, "jet.post_closing");
        assert_eq!(independent.version, 1);
        assert_eq!(
            independent.parameters,
            fa_verify::report::VerifiedProcedureParameters::PostClosing
        );
        assert_eq!(
            (independent.live_entries, independent.live_legs),
            (population, 0)
        );
        let replayed = decode_run(&verified.output).unwrap();
        assert_eq!(replayed, *certificate.report());
        assert_eq!(replayed.evidence, "FA-EVID-L03");
        assert!(replayed.parameters.is_empty());
        assert_eq!(
            replayed.work,
            Work {
                entries: population,
                legs: 0,
                comparisons,
            }
        );
        let observed: BTreeSet<_> = independent
            .findings
            .iter()
            .map(|finding| VId(finding.entry.expect("post-closing entry citation")))
            .collect();
        assert_eq!(observed, expected.into_iter().collect());
        for finding in &independent.findings {
            let entry = VId(finding.entry.unwrap());
            let (_, recorded_at) = f.book.read_entry(&f.cx(), entry).unwrap().unwrap();
            let after = recorded_at.0 - first_close.0;
            assert_eq!(
                finding.statistic,
                fa_verify::report::VerifiedProcedureStatistic::CommitsAfterClose {
                    period: "FY2026-P01".into(),
                    commits: after,
                }
            );
            let original = replayed
                .findings
                .iter()
                .find(|finding| finding.cites.first() == Some(&Cite::Entry(entry)))
                .unwrap();
            assert_eq!(original.severity, Severity::Medium);
            assert_eq!(original.statistic.population, population);
            assert_eq!(
                original.narrative,
                format!(
                    "recorded {after} commit(s) after the period's first transition to SoftClosed"
                )
            );
        }
        for excluded in [before_close, reversed, undo, february] {
            assert!(!observed.contains(&excluded));
        }
    }
}

#[test]
fn a_certificate_states_whether_there_was_anything_to_test_and_older_ones_still_replay() {
    use fa_verify::report::VerifiedRecordKind;

    let mut f = Fixture::new(126);
    f.post(1, "3000", "1000", 100_000, false);
    // The month is still open, so nothing can have been posted after its close.
    let untested = f.certify(&post_closing_request(&f)).certificate;
    post_closing_transition(
        &mut f,
        "FY2026-P01",
        PeriodTransition::SoftClose,
        b"coverage-close",
    );
    let tested = f.certify(&post_closing_request(&f)).certificate;
    let key = f.book.checkpoint_public_key();
    for (certificate, outcome, closes) in [(&untested, "not_tested", 0), (&tested, "tested", 1)] {
        assert!(certificate.report.findings.is_empty());
        let replayed = f
            .book
            .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), certificate)
            .unwrap()
            .unwrap();
        assert_eq!(replayed, certificate.report);
        assert_eq!(replayed.coverage.unwrap().label(), outcome);
        let produced = produce(&mut f, certificate);
        let coverage = verify(&produced, certificate, key)
            .procedure
            .unwrap()
            .coverage
            .expect("a new certificate states its coverage");
        assert_eq!(coverage.outcome(), outcome);
        assert_eq!(
            coverage.examined,
            [
                (VerifiedRecordKind::Postings, 1),
                (VerifiedRecordKind::PeriodTransitions, closes),
            ]
        );
    }

    // Each run with the coverage of the other. Every hash is repaired, so only
    // counting the journal again can tell.
    for (certificate, other) in [(&untested, &tested), (&tested, &untested)] {
        let mut forged = certificate.clone();
        forged.report.coverage = other.report.coverage.clone();
        reseal(&mut forged);
        let refusal = f
            .book
            .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &forged)
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.exit, exit::VERIFICATION);
        let produced = produce(&mut f, certificate);
        let bundle = replace_certificate(&produced.bundle.bytes, &forged);
        let error = verify_report_expected(&bundle, &[key], None, None, Some(forged.digest()))
            .expect_err("the journal shows other records");
        assert_eq!(error.predicate, "procedure_coverage", "{error}");
    }

    // The bytes issued for the same run before coverage was recorded: they
    // hold in the book and offline, and nobody infers a coverage for them.
    let mut older = untested.clone();
    older.report.coverage = None;
    reseal(&mut older);
    let replayed = f
        .book
        .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &older)
        .unwrap()
        .unwrap();
    assert_eq!(replayed.coverage, None);
    let produced = produce(&mut f, &older);
    let verified = verify(&produced, &older, key);
    assert_eq!(verified.procedure.unwrap().coverage, None);
}

#[test]
fn post_closing_refuses_resealed_findings_missing_close_records_and_unpinned_recipients() {
    let mut f = Fixture::new(125);
    let (before, _) = f.post(1, "3000", "1000", 100_000, false);
    post_closing_transition(
        &mut f,
        "FY2026-P01",
        PeriodTransition::SoftClose,
        b"post-closing-authenticated-close",
    );
    post_closing_transition(
        &mut f,
        "FY2026-P01",
        PeriodTransition::Reopen {
            to: fa_time::PeriodState::Open,
        },
        b"post-closing-authenticated-reopen",
    );
    f.post(2, "3000", "1000", 200_000, false);
    let certified = f.certify(&post_closing_request(&f)).certificate;
    let produced = produce(&mut f, &certified);
    let key = f.book.checkpoint_public_key();
    verify(&produced, &certified, key);
    for variant in [
        "omitted finding",
        "before-close entry",
        "distance",
        "period",
        "population",
        "transition work",
        "first-close state",
        "decision population",
    ] {
        let mut forged = certified.clone();
        match variant {
            "omitted finding" => forged.report.findings.clear(),
            "before-close entry" => forged.report.findings[0].cites[0] = Cite::Entry(before),
            "distance" => forged.report.findings[0].statistic.value += 1,
            "period" => forged.report.findings[0].cites[1] = Cite::Period("FY2026-P02".into()),
            "population" => forged.report.findings[0].statistic.population += 1,
            "transition work" => forged.report.work.comparisons += 1,
            "first-close state" => {
                forged.report.findings[0].narrative = forged.report.findings[0]
                    .narrative
                    .replace("SoftClosed", "Closed");
            }
            "decision population" => {
                forged
                    .report
                    .decision_card
                    .features
                    .iter_mut()
                    .find(|feature| feature.name == "population")
                    .unwrap()
                    .value += 1;
            }
            _ => unreachable!(),
        }
        reseal(&mut forged);
        let bundle = replace_certificate(&produced.bundle.bytes, &forged);
        let error = verify_report_expected(&bundle, &[key], None, None, Some(forged.digest()))
            .expect_err(variant);
        assert_eq!(
            error.predicate, "procedure_recomputation",
            "{variant}: {error}"
        );
    }
    for variant in ["version", "parameter", "cutoff", "input"] {
        let mut unsupported = certified.clone();
        match variant {
            "version" => unsupported.report.version = 2,
            "parameter" => unsupported
                .report
                .parameters
                .push(("window_days".into(), 3)),
            "cutoff" => unsupported.report.coordinate.effective_through = Some(day(31)),
            "input" => unsupported
                .report
                .inputs
                .push(("account".into(), "1000".into())),
            _ => unreachable!(),
        }
        assert!(unsupported.check_offline_profile().is_err(), "{variant}");
    }
    assert!(verify_report_expected(&produced.bundle.bytes, &[key], None, None, None).is_err());
    assert!(
        verify_report_expected(
            &produced.bundle.bytes,
            &[],
            None,
            Some(&produced.receipt),
            Some(certified.digest())
        )
        .is_err()
    );
    assert!(
        verify_report_expected(&produced.bundle.bytes, &[key], None, None, Some(&[0; 32])).is_err()
    );

    let bytes = &produced.bundle.bytes;
    let mut reader = Reader::new(bytes);
    reader.bytes(64, "format").unwrap();
    reader.u16("major").unwrap();
    reader.u16("minor").unwrap();
    for field in ["certificate", "checkpoint", "prefix"] {
        reader
            .bytes(MAX_PROCEDURE_CERTIFICATE_BYTES, field)
            .unwrap();
    }
    let count_offset = reader.offset();
    let count = reader.u32("records").unwrap();
    let records_offset = reader.offset();
    let mut removed = None;
    for _ in 0..count {
        let start = reader.offset();
        reader.u32("proposal length").unwrap();
        let record = reader
            .bytes(MAX_PROCEDURE_CERTIFICATE_BYTES, "record")
            .unwrap();
        if fa_model::Entry::decode(record).is_ok_and(|entry| {
            entry.proposal.idempotency_key == b"post-closing-authenticated-close"
        }) {
            assert!(removed.replace((start, reader.offset())).is_none());
        }
    }
    assert_eq!(reader.u32("migration bodies").unwrap(), 0);
    assert_eq!(reader.u32("registries").unwrap(), 6);
    let mut registry_names = Vec::new();
    let mut procedure_registry_end = None;
    for _ in 0..6 {
        let name = reader.str(128, "registry name").unwrap();
        let document = reader.bytes(1024 * 1024, "registry document").unwrap();
        assert!(!document.is_empty());
        registry_names.push(name);
        if name == "procedures" {
            procedure_registry_end = Some(reader.offset());
        }
    }
    reader.finish().unwrap();
    assert_eq!(
        registry_names,
        [
            "account_types",
            "entry_classes",
            "units",
            "foundations",
            "procedures",
            "sod_policy"
        ]
    );
    let mut changed_registry = bytes.clone();
    changed_registry[procedure_registry_end.unwrap() - 1] ^= 1;
    assert!(
        verify_report_expected(
            &changed_registry,
            &[key],
            None,
            None,
            Some(certified.digest())
        )
        .is_err(),
        "the original procedure registry is part of the verified closure"
    );
    let (start, end) = removed.expect("the exact first close is in the complete signed prefix");
    let mut writer = Writer::new();
    writer
        .fixed(&bytes[..count_offset])
        .u32(count - 1)
        .fixed(&bytes[records_offset..start])
        .fixed(&bytes[end..]);
    let omitted = writer.finish().unwrap();
    assert!(
        verify_report_expected(&omitted, &[key], None, None, Some(certified.digest())).is_err(),
        "omitting the close cannot erase an authenticated post-closing finding"
    );
}
