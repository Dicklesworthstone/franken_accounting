use super::*;

const ROUND_THREE: VerifiedProcedureParameters =
    VerifiedProcedureParameters::RoundAmounts { round_power: 3 };
const ROUND_TWO: VerifiedProcedureParameters =
    VerifiedProcedureParameters::RoundAmounts { round_power: 2 };

// Literal question framing tests profile admission only; the source and
// remaining report body still require independent replay before acceptance.
fn balance_screen_question(
    id: &str,
    evidence: &str,
    version: u16,
    through: Option<i32>,
    parameters: &[(&str, i128)],
    inputs: &[(&str, &str)],
    extended: bool,
) -> Vec<u8> {
    let mut output = Writer::default();
    output
        .bytes(b"fa:procedure-output:v1")
        .bytes(id.as_bytes())
        .u16(version)
        .u8(0)
        .bytes(evidence.as_bytes())
        .fixed(&[1; 16])
        .u64(9);
    if let Some(day) = through {
        output.u8(1).i32(day);
    } else {
        output.u8(0);
    }
    output.count(parameters.len());
    for (name, value) in parameters {
        output.bytes(name.as_bytes()).i128(*value);
    }
    output.count(inputs.len());
    for (name, value) in inputs {
        output.bytes(name.as_bytes()).bytes(value.as_bytes());
    }
    let mut certificate = Writer::default();
    certificate
        .bytes(if extended {
            b"fa:procedure-certificate:v2"
        } else {
            b"fa:procedure-certificate:v1"
        })
        .bytes(&[])
        .bytes(&[]);
    if extended {
        certificate.count(6);
        for _ in 0..6 {
            certificate.bytes(&[]);
        }
    }
    certificate
        .fixed(&[2; 32])
        .u128(7)
        .fixed(&[3; 32])
        .bytes(&output.buf);
    let digest = framed_hash(b"fa:procedure-certificate-digest:v1", &certificate.buf);
    certificate.fixed(&digest);
    certificate.buf
}

#[test]
fn cash_flow_questions_bind_v6_cutoff_and_a_checked_positive_horizon() {
    for through in [None, Some(i32::MIN), Some(i32::MAX)] {
        let bytes = balance_screen_question(
            "solvency.cash_flow_test",
            "FA-EVID-L53",
            6,
            through,
            &[("horizon_days", 30)],
            &[],
            true,
        );
        let decoded = decode(&bytes).unwrap();
        assert_eq!(
            decoded.parameters,
            VerifiedProcedureParameters::CashFlowSolvency {
                horizon_days: 30,
                same_day_order: None
            }
        );
        assert!(decoded.parameters.supports_cutoff(6));
        assert!(!decoded.parameters.supports_cutoff(5));
        assert!(!decoded.parameters.supports_cutoff(7));
        for order in [-1, 0, 1, 2, 3, i128::MAX] {
            let params = [("horizon_days", 30), ("same_day_order", order)];
            let question = |version| {
                balance_screen_question(
                    "solvency.cash_flow_test",
                    "FA-EVID-L53",
                    version,
                    through,
                    &params,
                    &[],
                    true,
                )
            };
            assert!(decode(&question(6)).is_err());
            if matches!(order, 1 | 2) {
                let ordered = decode(&question(7)).unwrap().parameters;
                assert_eq!(ordered.parameters(), params);
                assert!(ordered.supports_cutoff(7));
                assert!(!ordered.supports_cutoff(6));
            } else {
                assert_eq!(
                    decode(&question(7)).err().unwrap().predicate,
                    "procedure_profile"
                );
            }
        }
    }
    for (version, horizon, extended) in [
        (5, 30, true),
        (7, 30, true),
        (6, 0, true),
        (6, i128::from(i32::MAX) + 1, true),
        (6, 30, false),
    ] {
        let bytes = balance_screen_question(
            "solvency.cash_flow_test",
            "FA-EVID-L53",
            version,
            None,
            &[("horizon_days", horizon)],
            &[],
            extended,
        );
        assert_eq!(decode(&bytes).err().unwrap().predicate, "procedure_profile");
    }
}

#[test]
fn intercompany_questions_bind_v3_optional_cutoff_and_no_parameters_or_handles() {
    for through in [None, Some(i32::MIN), Some(i32::MAX)] {
        let bytes = balance_screen_question(
            "recon.intercompany",
            "FA-EVID-L41",
            3,
            through,
            &[],
            &[],
            true,
        );
        let decoded = decode(&bytes).unwrap();
        assert_eq!(
            decoded.parameters,
            VerifiedProcedureParameters::IntercompanyCoverage
        );
        assert_eq!(decoded.version, 3);
        assert_eq!(decoded.effective_through, through);
        assert!(decoded.parameters.supports_cutoff(3));
        assert!(!decoded.parameters.supports_cutoff(2));
    }
    for version in [0, 1, 2, 4, 5, u16::MAX] {
        let bytes = balance_screen_question(
            "recon.intercompany",
            "FA-EVID-L41",
            version,
            None,
            &[],
            &[],
            true,
        );
        assert!(decode(&bytes).is_err(), "unsupported version {version}");
    }
    for (evidence, parameters, inputs, extended) in [
        ("FA-EVID-L01", Vec::new(), Vec::new(), true),
        ("FA-EVID-L41", vec![("window_days", 1)], Vec::new(), true),
        (
            "FA-EVID-L41",
            Vec::new(),
            vec![("account", "00000000000000000000000000000001")],
            true,
        ),
        ("FA-EVID-L41", Vec::new(), Vec::new(), false),
    ] {
        let bytes = balance_screen_question(
            "recon.intercompany",
            evidence,
            3,
            Some(10),
            &parameters,
            &inputs,
            extended,
        );
        assert!(decode(&bytes).is_err());
    }
}

#[test]
fn balance_screen_v3_questions_admit_optional_cutoffs_and_parameter_endpoints() {
    for (id, evidence, parameter, values) in [
        (
            "aging.inventory",
            "FA-EVID-L49",
            "stale_days",
            [1, u32::MAX],
        ),
        (
            "solvency.balance_sheet_test",
            "FA-EVID-L52",
            "fair_value_haircut_bps",
            [0, 10_000],
        ),
    ] {
        for value in values {
            for through in [None, Some(i32::MIN), Some(i32::MAX)] {
                let bytes = balance_screen_question(
                    id,
                    evidence,
                    3,
                    through,
                    &[(parameter, i128::from(value))],
                    &[],
                    true,
                );
                let decoded = decode(&bytes).unwrap();
                let expected = if id == "aging.inventory" {
                    VerifiedProcedureParameters::InventoryAging { stale_days: value }
                } else {
                    VerifiedProcedureParameters::BalanceSheetSolvency {
                        fair_value_haircut_bps: value,
                    }
                };
                assert_eq!(decoded.parameters, expected);
                assert_eq!(decoded.version, 3);
                assert_eq!(decoded.effective_through, through);
                assert!(decoded.parameters.supports_cutoff(3));
                assert!(!decoded.parameters.supports_cutoff(2));
            }
        }
    }
}

#[test]
fn balance_screen_questions_reject_unsupported_laws_parameters_and_handles() {
    for (id, evidence, parameter, valid, lower, upper) in [
        (
            "aging.inventory",
            "FA-EVID-L49",
            "stale_days",
            90,
            1,
            i128::from(u32::MAX),
        ),
        (
            "solvency.balance_sheet_test",
            "FA-EVID-L52",
            "fair_value_haircut_bps",
            0,
            0,
            10_000,
        ),
    ] {
        for version in [0, 1, 2, 4, 5, u16::MAX] {
            let bytes = balance_screen_question(
                id,
                evidence,
                version,
                Some(10),
                &[(parameter, valid)],
                &[],
                true,
            );
            assert_eq!(decode(&bytes).err().unwrap().predicate, "procedure_profile");
        }
        for value in [i128::MIN, lower - 1, upper + 1, i128::MAX] {
            let bytes =
                balance_screen_question(id, evidence, 3, None, &[(parameter, value)], &[], true);
            assert_eq!(decode(&bytes).err().unwrap().predicate, "procedure_profile");
        }
        for bindings in [
            Vec::new(),
            vec![("unregistered_parameter", valid)],
            vec![(parameter, valid), (parameter, valid)],
        ] {
            let bytes = balance_screen_question(id, evidence, 3, None, &bindings, &[], true);
            assert!(decode(&bytes).is_err(), "{id}: {bindings:?}");
        }
        for (claimed_evidence, inputs, extended) in [
            ("FA-EVID-L01", Vec::new(), true),
            (
                evidence,
                vec![("account", "00000000000000000000000000000001")],
                true,
            ),
            (evidence, Vec::new(), false),
        ] {
            let bytes = balance_screen_question(
                id,
                claimed_evidence,
                3,
                None,
                &[(parameter, valid)],
                &inputs,
                extended,
            );
            assert!(
                decode(&bytes).is_err(),
                "{id}: {claimed_evidence}, {inputs:?}, extended={extended}"
            );
        }
    }
}

pub(super) fn sample_registry() -> Registry {
    registry()
}

pub(super) fn control_entry(identity: u128, class: u16) -> Entry {
    entry(identity, class, Vec::new())
}

fn registry() -> Registry {
    Registry {
        unit_scales: BTreeMap::from([(1, 2), (2, 0)]),
        unit_currencies: BTreeMap::from([(1, 840), (2, 392)]),
        account_types: BTreeMap::from([(0, 1), (1, 3)]),
        account_codes: BTreeMap::new(),
        account_roles: BTreeMap::new(),
        leg_parties: BTreeMap::new(),
        entry_facts: BTreeMap::new(),
        trace: None,
        open_items: None,
        policy_oid: [7; 32],
    }
}

// Retain every v1 arithmetic and negative-control test against the exact
// legacy wire law while testing the new date selector explicitly below.
fn recompute(
    book: [u8; 16],
    known_at: u64,
    profile: VerifiedProcedureParameters,
    entries: Vec<Entry>,
    registry: &Registry,
) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
    recompute_version(book, known_at, 1, None, profile, entries, registry)
}

fn entry(identity: u128, class: u16, legs: Vec<(u32, i128)>) -> Entry {
    Entry {
        identity,
        digest: hash_parts(b"test-entry", &[&identity.to_le_bytes()]),
        recorded_at: 1,
        effective: if legs.is_empty() { None } else { Some(0) },
        class,
        leg_accounts: legs
            .iter()
            .enumerate()
            .map(|(i, _)| (i as u128, i % 2 == 0))
            .collect(),
        legs,
        supersession: Vec::new(),
        settlements: Vec::new(),
        period: None,
        transition: None,
    }
}

fn population() -> Vec<Entry> {
    vec![
        entry(
            1,
            1,
            vec![(1, 9_007_199_254_800_000), (1, -9_007_199_254_800_000)],
        ),
        entry(256, 1, vec![(2, 1000), (2, 1000)]),
        entry(2, 1, vec![(1, 100_000), (1, 50_001), (1, 49_999)]),
        entry(3, 2, vec![(1, 100_000), (1, 100_000)]),
        entry(4, 1, vec![(1, 0), (1, 0)]),
        entry(5, 17, Vec::new()),
    ]
}

#[test]
fn benford_selects_currency_side_account_type_and_live_whole_unit_magnitudes() {
    let mut definitions = registry();
    definitions.unit_scales.insert(3, 6);
    definitions.account_types.insert(2, 5);
    let mut expense = entry(2, 1, vec![(1, 999), (1, 999)]);
    expense.leg_accounts[0].0 = 2;
    let original = entry(8, 1, vec![(1, 6_000), (1, 6_000)]);
    let mut undo = entry(9, 4, original.legs.clone());
    undo.recorded_at = 2;
    undo.supersession
        .push((original.identity, original.digest, 1));
    let entries = vec![
        entry(1, 1, vec![(1, 100), (1, 200)]),
        expense,
        entry(3, 1, vec![(2, 7), (2, 7)]),
        entry(4, 1, vec![(3, 9_000_000), (3, 9_000_000)]),
        entry(5, 1, vec![(1, 99), (1, 99)]),
        entry(6, 1, vec![(1, i128::MIN), (1, i128::MAX)]),
        entry(7, 2, vec![(1, 5_000), (1, 5_000)]),
        original,
        undo,
        entry(10, 17, Vec::new()),
    ];
    for (account_type, currency_iso4217, side, expected) in [
        (0, 840, 0, [2, 0, 0, 0, 0, 0, 0, 0, 1]),
        (0, 840, 1, [1, 1, 0, 0, 0, 0, 0, 0, 1]),
        (5, 840, 0, [0, 0, 0, 0, 0, 0, 0, 0, 1]),
        (5, 840, 1, [0; 9]),
        (1, 392, 0, [0, 0, 0, 0, 0, 0, 1, 0, 0]),
    ] {
        let parameters = VerifiedProcedureParameters::FirstDigit {
            account_type,
            currency_iso4217,
            side,
            mad_acceptable: 12,
            mad_close: 6,
            mad_marginal: 15,
            min_population: 1,
        };
        let (verified, output) = recompute_version(
            [1; 16],
            3,
            2,
            None,
            parameters,
            entries.clone(),
            &definitions,
        )
        .unwrap();
        assert_eq!(
            (
                verified.population,
                verified.live_entries,
                verified.live_legs,
                verified.comparisons,
            ),
            (10, 6, 12, 0)
        );
        assert_eq!(verified.findings.len(), 1);
        let finding = &verified.findings[0];
        assert_eq!(finding.entry, None);
        let observed = match finding.statistic {
            VerifiedProcedureStatistic::FirstDigitPopulation { counts }
            | VerifiedProcedureStatistic::FirstDigitMad { counts, .. } => counts,
            _ => panic!("Benford statistic"),
        };
        assert_eq!(observed, expected);
        assert_eq!(finding.population, expected.iter().sum::<u64>());
        let mut reversed = entries.clone();
        reversed.reverse();
        assert_eq!(
            recompute_version([1; 16], 3, 2, None, parameters, reversed, &definitions)
                .unwrap()
                .1,
            output
        );
        if (account_type, currency_iso4217, side) == (5, 840, 0) {
            let request = Certificate {
                source: &[],
                registry_digest: [0; 32],
                output: &output,
                digest: [0; 32],
                parameters,
                version: 2,
                book: [1; 16],
                known_at: 3,
                effective_through: None,
            };
            let mut changed = registry();
            changed.unit_scales.insert(3, 6);
            changed.account_types.insert(2, 1);
            assert_eq!(
                replay(&request, [1; 16], 3, entries.clone(), &changed)
                    .unwrap_err()
                    .predicate,
                "procedure_recomputation"
            );
            changed.account_types.remove(&2);
            assert_eq!(
                replay(&request, [1; 16], 3, entries.clone(), &changed)
                    .unwrap_err()
                    .predicate,
                "account_metadata"
            );
        }
    }
}

#[test]
fn exact_duplicates_require_the_same_accounts_sides_units_amounts_and_date() {
    let first = entry(1, 1, vec![(1, 100), (1, 100)]);
    let mut second = entry(256, 1, first.legs.clone());
    second.legs.reverse();
    second.leg_accounts.reverse();
    let mut different_account = entry(2, 1, first.legs.clone());
    different_account.leg_accounts[0].0 = 99;
    let mut different_side = entry(3, 1, first.legs.clone());
    different_side.leg_accounts[0].1 = false;
    let mut different_day = entry(4, 1, first.legs.clone());
    different_day.effective = Some(1);
    let entries = vec![
        first,
        second,
        different_account,
        different_side,
        different_day,
        entry(5, 1, vec![(2, 100), (2, 100)]),
        entry(6, 1, vec![(1, 101), (1, 101)]),
        entry(7, 2, vec![(1, 100), (1, 100)]),
        entry(8, 17, Vec::new()),
    ];
    let (verified, output) = recompute(
        [1; 16],
        9,
        VerifiedProcedureParameters::SameSameSame,
        entries.clone(),
        &registry(),
    )
    .unwrap();
    assert_eq!(
        (
            verified.population,
            verified.live_entries,
            verified.live_legs,
            verified.comparisons
        ),
        (9, 7, 14, 23)
    );
    assert_eq!(verified.findings.len(), 1);
    assert_eq!(
        verified.findings[0].statistic,
        VerifiedProcedureStatistic::DuplicateEntries {
            count: 2,
            entries: vec![1, 256],
        }
    );
    assert_eq!(verified.findings[0].population, 7);
    assert_eq!(
        verified.findings[0].narrative,
        "2 entries share the same legs and effective date"
    );
    let mut reordered = entries.clone();
    reordered.reverse();
    assert_eq!(
        recompute(
            [1; 16],
            9,
            VerifiedProcedureParameters::SameSameSame,
            reordered,
            &registry()
        )
        .unwrap()
        .1,
        output
    );
    let request = Certificate {
        source: &[],
        registry_digest: [0; 32],
        output: &output,
        digest: [0; 32],
        parameters: VerifiedProcedureParameters::SameSameSame,
        version: 1,
        book: [1; 16],
        known_at: 9,
        effective_through: None,
    };
    let mut omitted = entries.clone();
    omitted.retain(|entry| entry.identity != 256);
    let mut changed = entries;
    changed
        .iter_mut()
        .find(|entry| entry.identity == 256)
        .unwrap()
        .leg_accounts[0]
        .0 = 99;
    for population in [omitted, changed] {
        assert_eq!(
            replay(&request, [1; 16], 9, population, &registry())
                .unwrap_err()
                .predicate,
            "procedure_recomputation"
        );
    }
}

#[test]
fn exact_duplicate_lineage_distinguishes_ancestors_from_common_ancestors() {
    let mut root = entry(1, 1, vec![(1, 90), (1, 90)]);
    let mut left = entry(2, 1, vec![(1, 100), (1, 100)]);
    let mut right = entry(3, 1, left.legs.clone());
    let unrelated = entry(4, 1, left.legs.clone());
    left.supersession.push((root.identity, root.digest, 3));
    right.supersession.push((root.identity, root.digest, 3));
    for (same_legs, expected) in [(false, vec![2, 3, 4]), (true, vec![1, 4])] {
        if same_legs {
            root.legs = left.legs.clone();
        }
        let (verified, _) = recompute(
            [1; 16],
            9,
            VerifiedProcedureParameters::SameSameSame,
            vec![root.clone(), left.clone(), right.clone(), unrelated.clone()],
            &registry(),
        )
        .unwrap();
        assert_eq!(
            verified.comparisons, 30,
            "four inputs, two edges, three tree nodes, six selection charges and eight sort charges"
        );
        assert_eq!(verified.findings.len(), 1);
        assert_eq!(
            verified.findings[0].statistic,
            VerifiedProcedureStatistic::DuplicateEntries {
                count: expected.len() as u64,
                entries: expected,
            }
        );
        assert_eq!(verified.findings[0].population, 4);
    }
}

#[test]
fn exact_duplicate_multi_parent_lineage_replays_directed_search_and_work() {
    let first = entry(1, 1, vec![(1, 90), (1, 90)]);
    let second = entry(2, 1, vec![(1, 91), (1, 91)]);
    let mut left = entry(3, 1, vec![(1, 100), (1, 100)]);
    left.supersession = vec![(1, first.digest, 3), (2, second.digest, 3)];
    let mut right = entry(4, 1, left.legs.clone());
    right.supersession = left.supersession.clone();
    for (related, comparisons, findings) in [(false, 39, 1), (true, 42, 0)] {
        if related {
            right.supersession.push((left.identity, left.digest, 3));
        }
        let (verified, _) = recompute(
            [1; 16],
            9,
            VerifiedProcedureParameters::SameSameSame,
            vec![first.clone(), second.clone(), left.clone(), right.clone()],
            &registry(),
        )
        .unwrap();
        assert_eq!(verified.comparisons, comparisons);
        assert_eq!(verified.findings.len(), findings);
    }
}

#[test]
fn exact_duplicate_large_groups_keep_full_counts_and_bounded_ordered_citations() {
    let entries: Vec<_> = (1..=4097)
        .map(|id| entry(id, 1, vec![(1, 100), (1, 100)]))
        .collect();
    let (verified, _) = recompute(
        [1; 16],
        9,
        VerifiedProcedureParameters::SameSameSame,
        entries,
        &registry(),
    )
    .unwrap();
    assert_eq!(verified.comparisons, 53_261);
    assert_eq!(verified.findings.len(), 1);
    let VerifiedProcedureStatistic::DuplicateEntries { count, entries } =
        &verified.findings[0].statistic
    else {
        panic!("duplicate finding")
    };
    assert_eq!(*count, 4097);
    assert_eq!(entries, &(1..=4096).collect::<Vec<_>>());
    assert_eq!(
        verified.findings[0].narrative,
        "4097 entries share the same legs and effective date (the first 4096 by entry id cited)"
    );
}

#[test]
fn exact_scale_zero_and_large_amounts_use_live_legs_and_canonical_cite_order() {
    let (verified, output) = recompute([1; 16], 9, ROUND_THREE, population(), &registry()).unwrap();
    assert_eq!(
        (
            verified.population,
            verified.live_entries,
            verified.live_legs
        ),
        (6, 4, 9)
    );
    assert_eq!(
        verified
            .findings
            .iter()
            .map(|f| {
                let VerifiedProcedureStatistic::RoundLegs { ordinals } = &f.statistic else {
                    panic!("round-amount finding")
                };
                (
                    f.entry.expect("round-amount entry"),
                    f.severity,
                    ordinals.clone(),
                )
            })
            .collect::<Vec<_>>(),
        vec![(256, 2, vec![0, 1]), (1, 2, vec![0, 1]), (2, 1, vec![0])]
    );
    assert_eq!(
        verified.findings[2].narrative,
        "1 of 3 legs are whole multiples of 10^3 units"
    );
    let mut reordered = population();
    reordered.reverse();
    assert_eq!(
        recompute([1; 16], 9, ROUND_THREE, reordered, &registry())
            .unwrap()
            .1,
        output
    );
    let request = Certificate {
        source: &[],
        registry_digest: [0; 32],
        output: &output,
        digest: [0; 32],
        book: [1; 16],
        known_at: 9,
        parameters: ROUND_THREE,
        version: 1,
        effective_through: None,
    };
    assert_eq!(
        replay(&request, [1; 16], 9, population(), &registry())
            .unwrap()
            .0,
        verified
    );
    let mut forged = output.clone();
    *forged.last_mut().unwrap() ^= 1;
    let forged = Certificate {
        output: &forged,
        ..request
    };
    assert_eq!(
        replay(&forged, [1; 16], 9, population(), &registry())
            .unwrap_err()
            .predicate,
        "procedure_recomputation"
    );
    assert_eq!(
        replay(&request, [2; 16], 9, population(), &registry())
            .unwrap_err()
            .predicate,
        "procedure_selection"
    );
}

#[test]
fn reversal_chains_restore_by_parity_even_when_identity_order_is_reversed() {
    for length in 0..64 {
        let mut entries = vec![entry(1000, 1, vec![(1, 100_000), (1, 100_000)])];
        for ordinal in 1..=length {
            let previous = entries.last().unwrap();
            let mut reversal = entry(1000 - ordinal, 4, previous.legs.clone());
            reversal
                .supersession
                .push((previous.identity, previous.digest, 1));
            entries.push(reversal);
        }
        let (verified, _) = recompute([1; 16], 9, ROUND_THREE, entries, &registry()).unwrap();
        assert_eq!(verified.population, length as u64 + 1);
        assert_eq!(verified.live_entries, u64::from(length % 2 == 0));
        assert_eq!(verified.live_legs, 2 * u64::from(length % 2 == 0));
        assert_eq!(verified.findings.len(), usize::from(length % 2 == 0));
        if let Some(finding) = verified.findings.first() {
            assert_eq!(finding.entry, Some(1000));
        }
    }
}

#[test]
fn invalid_lineage_unknown_units_and_overflow_cannot_produce_a_result() {
    let original = entry(1, 1, vec![(1, 100_000)]);
    let mut first = entry(2, 4, original.legs.clone());
    first
        .supersession
        .push((original.identity, original.digest, 1));
    let mut second = entry(3, 4, original.legs.clone());
    second.supersession = first.supersession.clone();
    assert_eq!(
        liveness(&[original, first, second], None)
            .unwrap_err()
            .predicate,
        "procedure_lineage"
    );

    let mut a = entry(1, 4, vec![(1, 100_000)]);
    let mut b = entry(2, 4, a.legs.clone());
    a.supersession.push((b.identity, b.digest, 1));
    b.supersession.push((a.identity, a.digest, 1));
    assert_eq!(
        liveness(&[a, b], None).unwrap_err().predicate,
        "procedure_lineage"
    );

    let mut replacement = entry(1, 1, vec![(1, 100_000)]);
    replacement.supersession.push((2, [0; 32], 2));
    assert_eq!(
        recompute([1; 16], 9, ROUND_THREE, vec![replacement], &registry())
            .unwrap_err()
            .predicate,
        "procedure_profile"
    );
    let unknown = entry(1, 1, vec![(99, 100_000)]);
    assert_eq!(
        recompute([1; 16], 9, ROUND_THREE, vec![unknown], &registry())
            .unwrap_err()
            .predicate,
        "procedure_units"
    );
    let mut large_scale = registry();
    large_scale.unit_scales.insert(1, 38);
    assert_eq!(
        recompute([1; 16], 9, ROUND_THREE, population(), &large_scale)
            .unwrap_err()
            .predicate,
        "procedure_arithmetic"
    );
    let too_many_cites = entry(1, 1, vec![(1, 100_000); MAX_CITES]);
    assert_eq!(
        recompute([1; 16], 9, ROUND_THREE, vec![too_many_cites], &registry())
            .unwrap_err()
            .predicate,
        "bounded_input"
    );
}

#[test]
fn decision_card_changes_at_the_total_entry_population_threshold() {
    // Controls affect the decision population without creating monetary
    // work or findings. This distinguishes it from the live-leg population.
    // Under FADC v2 (fa-r8zg.20), uncalibrated runs at 99, 100, and 101 NEVER
    // claim `split_conformal_calibrated`; retained FADC v1 replay still
    // reproduces historical v1 cards byte-for-byte.
    let controls = |n| (0..n).map(|id| entry(id, 17, Vec::new())).collect();
    for n in [99u64, 100, 101] {
        let (v2, _) =
            recompute([1; 16], 9, ROUND_TWO, controls(u128::from(n)), &registry()).unwrap();
        assert_eq!(v2.population, n);
        assert_eq!(&v2.decision_card[..6], b"FADC\x02\x00");
        assert!(
            !v2.decision_card
                .windows(b"split_conformal_calibrated".len())
                .any(|w| w == b"split_conformal_calibrated"),
            "FADC v2 uncalibrated card must never claim split_conformal_calibrated at n={n}"
        );
        // Ends with reason=Uncalibrated (7) and cited_threshold_card=None (0).
        assert_eq!(&v2.decision_card[v2.decision_card.len() - 2..], &[7u8, 0u8]);
    }

    // Retained FADC v1 replay still reproduces historical v1 bytes at 99 vs 100.
    let (small, _) =
        recompute_version_v1([1; 16], 9, 1, None, ROUND_TWO, controls(99), &registry()).unwrap();
    let (large, _) =
        recompute_version_v1([1; 16], 9, 1, None, ROUND_TWO, controls(100), &registry()).unwrap();
    assert_eq!(
        (small.live_entries, large.live_legs, large.findings.len()),
        (0, 0, 0)
    );
    assert_eq!(small.decision_card[small.decision_card.len() - 17], 3);
    assert_eq!(
        &small.decision_card[small.decision_card.len() - 16..small.decision_card.len() - 8],
        &2400u64.to_le_bytes()
    );
    assert_eq!(
        &small.decision_card[small.decision_card.len() - 8..],
        &1500u64.to_le_bytes()
    );
    let action = b"split_conformal_calibrated";
    let suffix = large.decision_card.len() - action.len() - 5;
    assert_eq!(large.decision_card[suffix], 6);
    assert_eq!(&large.decision_card[suffix + 5..], action);
    assert_ne!(small.decision_card_digest, large.decision_card_digest);
}

pub(in crate::report) fn verify_forged_calibration_claim_is_rejected_offline() {
    let controls = |n| (0..n).map(|id| entry(id, 17, Vec::new())).collect();
    let reg = registry();

    // 1. Honest uncalibrated FADC v2 output at population 100 verifies cleanly.
    let (honest_v2, v2_output) =
        recompute_version([1; 16], 9, 2, None, ROUND_TWO, controls(100), &reg).unwrap();
    let req_v2 = Certificate {
        source: &[],
        registry_digest: [0; 32],
        output: &v2_output,
        digest: [0; 32],
        parameters: ROUND_TWO,
        version: 2,
        book: [1; 16],
        known_at: 9,
        effective_through: None,
    };
    let (verified_v2, _) = replay(&req_v2, [1; 16], 9, controls(100), &reg)
        .expect("honest uncalibrated FADC v2 output must verify");
    assert_eq!(verified_v2.decision_card, honest_v2.decision_card);

    // 2. Retained historical FADC v1 output at population 100 still verifies unchanged.
    let (_, v1_output) =
        recompute_version_v1([1; 16], 9, 2, None, ROUND_TWO, controls(100), &reg).unwrap();
    let req_v1 = Certificate {
        source: &[],
        registry_digest: [0; 32],
        output: &v1_output,
        digest: [0; 32],
        parameters: ROUND_TWO,
        version: 2,
        book: [1; 16],
        known_at: 9,
        effective_through: None,
    };
    replay(&req_v1, [1; 16], 9, controls(100), &reg)
        .expect("retained historical FADC v1 output must keep verifying byte-for-byte");

    // 3. Forged FADC v2 card claiming `split_conformal_calibrated` (both with None
    //    and with a fabricated cited card digest) is rejected offline as `procedure_calibration`.
    let (_, prefix) = recompute_with_intercompany(
        [1; 16],
        9,
        2,
        None,
        ROUND_TWO,
        controls(100),
        &reg,
        None,
        None,
    )
    .unwrap();
    for cited in [None, Some([0xABu8; 32])] {
        let mut forged_card = decision_card_v1(&reg.policy_oid, ROUND_TWO, 2, 100);
        // Flip FADC version header from 1 to 2 and append cited_threshold_card option.
        forged_card[4] = 2;
        forged_card[5] = 0;
        match cited {
            None => forged_card.push(0),
            Some(d) => {
                forged_card.push(1);
                forged_card.extend_from_slice(&d);
            }
        }
        let forged_digest = framed_hash(b"fa:decision-card:v1", &forged_card);
        let mut forged_output = Writer {
            buf: prefix.clone(),
        };
        forged_output.bytes(&forged_card).fixed(&forged_digest);
        let req_forged = Certificate {
            source: &[],
            registry_digest: [0; 32],
            output: &forged_output.buf,
            digest: [0; 32],
            parameters: ROUND_TWO,
            version: 2,
            book: [1; 16],
            known_at: 9,
            effective_through: None,
        };
        let err = replay(&req_forged, [1; 16], 9, controls(100), &reg)
            .expect_err("forged split_conformal_calibrated FADC v2 card must be rejected");
        assert_eq!(err.predicate, "procedure_calibration", "{err:?}");
    }
}

fn timing_entry(identity: u128, effective: i32, end: i32) -> Entry {
    let mut value = entry(identity, 1, vec![(1, 100_000), (1, 100_000)]);
    value.effective = Some(effective);
    value.period = Some(EntryPeriod {
        code: "FY2026-P01".into(),
        effective,
        end,
        document: None,
    });
    value
}

fn replacement_population() -> Vec<Entry> {
    let original = timing_entry(1000, 27, 32);
    let mut undo = entry(2, 4, original.legs.clone());
    undo.recorded_at = 2;
    undo.effective = Some(28);
    undo.supersession
        .push((original.identity, original.digest, 1));
    let digest = hash_parts(
        b"fa:vid:replacement:v1",
        &[&original.identity.to_le_bytes()],
    );
    let identity = u128::from_le_bytes(digest[..16].try_into().unwrap());
    let mut corrected = timing_entry(identity, 29, 32);
    corrected.class = 5;
    corrected.recorded_at = 2;
    corrected.legs = vec![(1, 200_000), (1, 200_000)];
    corrected
        .supersession
        .push((original.identity, original.digest, 2));
    let mut payment = timing_entry(3, 30, 32);
    payment.recorded_at = 3;
    payment.legs = vec![(1, 50_000), (1, 50_000)];
    payment
        .settlements
        .push((corrected.identity, corrected.digest));
    vec![original, undo, corrected, payment]
}

#[test]
fn resolved_replacements_use_the_complete_prefix_before_effective_selection() {
    let entries = replacement_population();
    let replacement = entries[2].identity;
    for profile in [
        ROUND_THREE,
        VerifiedProcedureParameters::PeriodEndTiming { window_days: 3 },
    ] {
        for (through, live_entries) in [(26, 0), (27, 1), (28, 0), (29, 1), (30, 2)] {
            let (verified, _) = recompute_version(
                [1; 16],
                3,
                2,
                Some(through),
                profile,
                entries.clone(),
                &registry(),
            )
            .unwrap();
            assert_eq!(verified.population, 4);
            assert_eq!(verified.live_entries, live_entries);
            if through == 29 {
                assert_eq!(verified.findings.len(), 1);
                assert_eq!(verified.findings[0].entry, Some(replacement));
            }
        }
        let (legacy, _) = recompute([1; 16], 3, profile, entries.clone(), &registry()).unwrap();
        let (current, _) =
            recompute_version([1; 16], 3, 2, None, profile, entries.clone(), &registry()).unwrap();
        assert_eq!(legacy.findings, current.findings);
        assert_eq!(legacy.inputs_digest, current.inputs_digest);
    }
    // A certificate whose recorded population ended before that payment
    // replays as well: the payment refers to the replacement by the name its
    // target gives it, and is no witness of that name (fa-trhi).
    for through in [None, Some(26), Some(29)] {
        assert_eq!(
            recompute_version(
                [1; 16],
                2,
                2,
                through,
                ROUND_THREE,
                entries[..3].to_vec(),
                &registry(),
            )
            .unwrap()
            .0
            .population,
            3
        );
    }
}

#[test]
fn replacement_identity_requires_signed_digest_time_namespace_and_paired_lineage() {
    for (variant, predicate) in [
        ("missing pair", "procedure_lineage"),
        ("different commit", "procedure_lineage"),
        ("target digest", "procedure_lineage"),
        ("target time", "procedure_lineage"),
        ("duplicate identity", "procedure_lineage"),
        ("legacy identity", "procedure_profile"),
    ] {
        let mut entries = replacement_population();
        match variant {
            "missing pair" => {
                entries.remove(1);
            }
            "different commit" => entries[1].recorded_at = 1,
            "target digest" => entries[2].supersession[0].1[0] ^= 1,
            "target time" => entries[0].recorded_at = 2,
            "duplicate identity" => entries.push(entries[0].clone()),
            "legacy identity" => entries[2].identity ^= 1,
            _ => unreachable!(),
        }
        for through in [None, Some(26), Some(29)] {
            assert_eq!(
                recompute_version(
                    [1; 16],
                    3,
                    2,
                    through,
                    ROUND_THREE,
                    entries.clone(),
                    &registry(),
                )
                .unwrap_err()
                .predicate,
                predicate,
                "{variant} at {through:?}"
            );
        }
    }
    // The later payment is no witness of the replacement's name (fa-trhi).
    // Without it, or with it changed, the population replays and the
    // replacement keeps the name its signed target gives it.
    let replacement = replacement_population()[2].identity;
    for variant in [
        "missing witness",
        "witness digest",
        "witness time",
        "pending witness",
        "migration witness",
        "control witness",
    ] {
        let mut entries = replacement_population();
        match variant {
            "missing witness" => {
                entries.pop();
            }
            "witness digest" => entries[3].settlements[0].1[0] ^= 1,
            "witness time" => entries[3].recorded_at = 2,
            "pending witness" => entries[3].class = 2,
            "migration witness" => entries[3].class = 12,
            "control witness" => entries[3].legs.clear(),
            _ => unreachable!(),
        }
        for through in [None, Some(29)] {
            let (verified, _) = recompute_version(
                [1; 16],
                3,
                2,
                through,
                ROUND_THREE,
                entries.clone(),
                &registry(),
            )
            .unwrap_or_else(|error| panic!("{variant} at {through:?}: {error}"));
            assert_eq!(
                verified
                    .findings
                    .iter()
                    .map(|finding| finding.entry)
                    .collect::<Vec<_>>(),
                [Some(replacement)],
                "{variant} at {through:?}"
            );
        }
    }
}

/// With no later entry referring to it, a replacement keeps the name its
/// signed target gives it, the one a later reference would use (fa-trhi).
#[test]
fn an_unreferenced_replacement_has_the_identity_its_target_gives_it() {
    let entries = replacement_population();
    let replacement = entries[2].identity;
    let unreferenced = entries[..3].to_vec();
    for profile in [
        ROUND_THREE,
        VerifiedProcedureParameters::PeriodEndTiming { window_days: 3 },
    ] {
        for (through, live_entries) in [(26, 0), (27, 1), (28, 0), (29, 1), (30, 1)] {
            let (verified, _) = recompute_version(
                [1; 16],
                2,
                2,
                Some(through),
                profile,
                unreferenced.clone(),
                &registry(),
            )
            .unwrap();
            assert_eq!(verified.population, 3);
            assert_eq!(verified.live_entries, live_entries, "through {through}");
            if through == 29 {
                assert_eq!(verified.findings.len(), 1);
                assert_eq!(verified.findings[0].entry, Some(replacement));
            }
        }
    }
    // Any other name is refused: the verifier never takes it from the producer.
    let mut renamed = unreferenced;
    renamed[2].identity ^= 1;
    assert_eq!(
        recompute_version([1; 16], 2, 2, Some(29), ROUND_THREE, renamed, &registry())
            .unwrap_err()
            .predicate,
        "procedure_profile"
    );
}

/// A book from before 2026-10-17 named a replacement by its caller's key.
/// A signed reference to that name refuses the procedure (fa-trhi).
#[test]
fn a_reference_to_the_old_replacement_alias_is_refused() {
    let entries = replacement_population();
    let replacement = entries[2].identity;
    // The caller's key name, which is no entry's identity.
    let key_name: u128 = 0x6b65_795f_6e61_6d65;
    let names = entries.iter().map(|entry| {
        (
            entry.identity,
            (entry.identity == replacement).then_some(key_name),
        )
    });
    let key_names = replacement_key_names(names);
    assert_eq!(key_names, BTreeSet::from([key_name]));
    assert!(
        replacement_key_names([(1, Some(2)), (2, None)]).is_empty(),
        "a key name that is also an entry's identity names that entry"
    );
    refuse_key_named_references(&entries, &key_names).unwrap();

    let mut paid = entries.clone();
    paid[3].settlements[0].0 = key_name;
    let mut reversed = entries.clone();
    let mut undo = entry(4, 4, entries[2].legs.clone());
    undo.recorded_at = 3;
    undo.supersession.push((key_name, entries[2].digest, 1));
    reversed.push(undo);
    for (reference, population) in [("settlement", &paid), ("reversal", &reversed)] {
        let error = refuse_key_named_references(population, &key_names).unwrap_err();
        assert_eq!(error.predicate, "procedure_identity", "{reference}");
        assert!(
            error.detail.contains(&format!("{key_name:032x}")),
            "{reference}: {error}"
        );
    }
    // Without that old name, the same population is not refused.
    refuse_key_named_references(&paid, &BTreeSet::new()).unwrap();
}

#[test]
fn replacement_supersession_tracks_reversal_and_restoration_independently() {
    let mut entries = replacement_population();
    entries.pop();
    let original = entries[0].identity;
    let corrected = entries[2].identity;
    for (identity, target, effective) in [(10, 1, 30), (11, 2, 31), (12, 4, 32)] {
        let mut undo = entry(identity, 4, entries[target].legs.clone());
        undo.recorded_at = entries.len() as u64;
        undo.effective = Some(effective);
        undo.supersession
            .push((entries[target].identity, entries[target].digest, 1));
        entries.push(undo);
    }
    for (through, expected) in [
        (28, None),
        (29, Some(corrected)),
        (30, Some(corrected)),
        (31, Some(original)),
        (32, Some(corrected)),
    ] {
        let (verified, _) = recompute_version(
            [1; 16],
            5,
            2,
            Some(through),
            ROUND_THREE,
            entries.clone(),
            &registry(),
        )
        .unwrap();
        assert_eq!(verified.live_entries, u64::from(expected.is_some()));
        assert_eq!(
            verified
                .findings
                .iter()
                .map(|finding| finding.entry.expect("entry-specific finding"))
                .collect::<Vec<_>>(),
            expected.into_iter().collect::<Vec<_>>()
        );
    }
}

#[test]
fn balance_screen_v3_cutoff_precedes_reversal_parity_and_restores_original_citations() {
    let mut definitions = registry();
    definitions.account_types.insert(1, 2);
    definitions.account_codes.insert(0, "A-stock".into());
    definitions
        .account_roles
        .insert(0, BTreeSet::from(["inventory".into()]));
    let original = entry(1000, 1, vec![(1, 100), (1, 100)]);
    let mut reversed = entry(2, 4, original.legs.clone());
    reversed.recorded_at = 2;
    reversed.effective = Some(20);
    reversed.leg_accounts = vec![(0, false), (1, true)];
    reversed
        .supersession
        .push((original.identity, original.digest, 1));
    let mut restored = entry(3, 4, original.legs.clone());
    restored.recorded_at = 3;
    restored.effective = Some(30);
    restored
        .supersession
        .push((reversed.identity, reversed.digest, 1));
    let entries = vec![
        original,
        reversed,
        restored,
        entry(4, 17, Vec::new()),
        entry(5, 2, vec![(1, 1_000), (1, 1_000)]),
    ];
    for (profile, expected_comparisons, expected_statistic_population) in [
        (
            VerifiedProcedureParameters::InventoryAging { stale_days: 5 },
            1,
            1,
        ),
        (
            VerifiedProcedureParameters::BalanceSheetSolvency {
                fair_value_haircut_bps: 5_000,
            },
            2,
            2,
        ),
    ] {
        let mut input_digests = BTreeSet::new();
        for (through, expected_live) in [(-1, 0), (10, 1), (20, 0), (30, 1)] {
            let (verified, output) = recompute_version(
                [1; 16],
                9,
                3,
                Some(through),
                profile,
                entries.clone(),
                &definitions,
            )
            .unwrap();
            assert_eq!(
                verified.population, 5,
                "controls, pending entries and future reversals remain in the authenticated source"
            );
            assert_eq!(
                (
                    verified.live_entries,
                    verified.live_legs,
                    verified.comparisons
                ),
                (
                    expected_live,
                    expected_live * 2,
                    expected_live * expected_comparisons
                )
            );
            assert_eq!(verified.findings.len() as u64, expected_live);
            assert!(input_digests.insert(verified.inputs_digest));
            if let Some(finding) = verified.findings.first() {
                assert_eq!(finding.population, expected_statistic_population);
                assert_eq!(finding.entry, None);
                match profile {
                    VerifiedProcedureParameters::InventoryAging { .. } => {
                        assert_eq!(finding.severity, 3);
                        assert_eq!(
                            finding.statistic,
                            VerifiedProcedureStatistic::StaleInventory {
                                account: 0,
                                unit: 1,
                                amount: 100,
                                scale: 2,
                                legs: vec![(1000, 0)],
                            }
                        );
                    }
                    VerifiedProcedureParameters::BalanceSheetSolvency { .. } => {
                        assert_eq!(finding.severity, 4);
                        assert_eq!(
                            finding.statistic,
                            VerifiedProcedureStatistic::InsolvencyDeficit {
                                unit: 1,
                                amount: 50,
                                scale: 2,
                                accounts: vec![0, 1],
                                entries: vec![1000],
                            }
                        );
                    }
                    _ => unreachable!(),
                }
            }
            let request = Certificate {
                source: &[],
                registry_digest: [0; 32],
                output: &output,
                digest: [0; 32],
                parameters: profile,
                version: 3,
                book: [1; 16],
                known_at: 9,
                effective_through: Some(through),
            };
            assert_eq!(
                replay(&request, [1; 16], 9, entries.clone(), &definitions)
                    .unwrap()
                    .0,
                verified
            );
            let forged = Certificate {
                effective_through: Some(through + 1),
                ..request
            };
            assert_eq!(
                replay(&forged, [1; 16], 9, entries.clone(), &definitions)
                    .unwrap_err()
                    .predicate,
                "procedure_recomputation"
            );
        }
    }
}

#[test]
fn v2_cutoff_precedes_reversal_parity_and_retains_undated_population() {
    let original = timing_entry(1000, 28, 31);
    let mut reversed = entry(2, 4, original.legs.clone());
    reversed.effective = Some(29);
    reversed
        .supersession
        .push((original.identity, original.digest, 1));
    let mut restored = entry(3, 4, reversed.legs.clone());
    restored.effective = Some(30);
    restored
        .supersession
        .push((reversed.identity, reversed.digest, 1));
    let entries = vec![original, reversed, restored, entry(4, 17, Vec::new())];
    for profile in [
        ROUND_THREE,
        VerifiedProcedureParameters::PeriodEndTiming { window_days: 3 },
    ] {
        let mut digests = BTreeSet::new();
        for (through, expected_live) in [(27, 0), (28, 1), (29, 0), (30, 1)] {
            let (verified, output) = recompute_version(
                [1; 16],
                9,
                2,
                Some(through),
                profile,
                entries.clone(),
                &registry(),
            )
            .unwrap();
            assert_eq!(verified.version, 2);
            assert_eq!(verified.effective_through, Some(through));
            assert_eq!(
                verified.population, 4,
                "controls and later-effective entries stay bound"
            );
            assert_eq!(verified.live_entries, expected_live);
            assert_eq!(verified.findings.len() as u64, expected_live);
            assert!(digests.insert(verified.inputs_digest));
            let request = Certificate {
                source: &[],
                registry_digest: [0; 32],
                output: &output,
                digest: [0; 32],
                parameters: profile,
                version: 2,
                book: [1; 16],
                known_at: 9,
                effective_through: Some(through),
            };
            assert_eq!(
                replay(&request, [1; 16], 9, entries.clone(), &registry())
                    .unwrap()
                    .0,
                verified
            );
            let forged = Certificate {
                effective_through: Some(through + 1),
                ..request
            };
            assert_eq!(
                replay(&forged, [1; 16], 9, entries.clone(), &registry())
                    .unwrap_err()
                    .predicate,
                "procedure_recomputation"
            );
        }
        let (legacy, legacy_output) =
            recompute([1; 16], 9, profile, entries.clone(), &registry()).unwrap();
        let (current, current_output) =
            recompute_version([1; 16], 9, 2, None, profile, entries.clone(), &registry()).unwrap();
        assert_eq!(legacy.findings, current.findings);
        assert_eq!(legacy.inputs_digest, current.inputs_digest);
        assert_ne!(legacy.parameters_digest, current.parameters_digest);
        assert_ne!(
            legacy_output, current_output,
            "the new law has its own version"
        );
    }
}

#[test]
fn period_end_uses_the_exclusive_end_and_live_posting_population() {
    let mut pending = timing_entry(5, 30, 31);
    pending.class = 2;
    let entries = vec![
        timing_entry(1, 27, 31),
        timing_entry(2, 28, 31),
        timing_entry(3, 29, 31),
        timing_entry(4, 30, 31),
        pending,
        entry(6, 17, Vec::new()),
    ];
    for (window_days, expected) in [
        (0, vec![]),
        (1, vec![(4, 0)]),
        (3, vec![(2, 2), (3, 1), (4, 0)]),
    ] {
        let (verified, _) = recompute(
            [1; 16],
            9,
            VerifiedProcedureParameters::PeriodEndTiming { window_days },
            entries.clone(),
            &registry(),
        )
        .unwrap();
        assert_eq!(verified.procedure, "jet.period_end_timing");
        assert_eq!(
            (
                verified.population,
                verified.live_entries,
                verified.live_legs
            ),
            (6, 4, 0)
        );
        let observed: Vec<_> = verified
            .findings
            .iter()
            .map(|finding| {
                let VerifiedProcedureStatistic::DaysToPeriodEnd { period, days } =
                    &finding.statistic
                else {
                    panic!("period-end finding")
                };
                assert_eq!(period, "FY2026-P01");
                assert_eq!(finding.severity, 1);
                assert_eq!(finding.population, 4);
                (finding.entry.expect("period-end entry"), *days)
            })
            .collect();
        assert_eq!(observed, expected);
    }
}

#[test]
fn period_end_requires_authenticated_periods_and_widens_day_arithmetic() {
    let profile = VerifiedProcedureParameters::PeriodEndTiming { window_days: 3 };
    assert_eq!(
        recompute(
            [1; 16],
            9,
            profile,
            vec![entry(1, 1, vec![(1, 100_000)])],
            &registry(),
        )
        .unwrap_err()
        .predicate,
        "procedure_period"
    );
    let (verified, _) = recompute(
        [1; 16],
        9,
        profile,
        vec![
            timing_entry(1, i32::MIN, i32::MAX),
            timing_entry(2, i32::MIN, i32::MIN + 1),
            timing_entry(3, i32::MAX, i32::MAX),
        ],
        &registry(),
    )
    .unwrap();
    assert_eq!(verified.findings.len(), 1);
    assert_eq!(verified.findings[0].entry, Some(2));
    assert_eq!(verified.findings[0].statistic.value(), 0);
}

#[test]
fn period_end_reversal_chains_restore_the_original_period_observation() {
    let original = timing_entry(1000, 30, 31);
    let mut entries = vec![original];
    for length in 0..16 {
        let (verified, _) = recompute(
            [1; 16],
            9,
            VerifiedProcedureParameters::PeriodEndTiming { window_days: 3 },
            entries.clone(),
            &registry(),
        )
        .unwrap();
        assert_eq!(verified.live_entries, u64::from(length % 2 == 0));
        assert_eq!(verified.live_legs, 0);
        assert_eq!(verified.findings.len(), usize::from(length % 2 == 0));
        let previous = entries.last().unwrap();
        let mut reversal = entry(999 - length, 4, previous.legs.clone());
        reversal
            .supersession
            .push((previous.identity, previous.digest, 1));
        entries.push(reversal);
    }
}
