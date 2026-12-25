//! Separate wire encoders and literal expectations for original-leg partitions.
//! Repaired hashes never substitute for replaying authenticated source detail.
use super::*;

type Split = ([u8; 32], u32, String, Vec<(u8, i128)>);

#[derive(Clone)]
struct SplitDefinition {
    name: String,
    accounts: Vec<u128>,
    splits: Vec<Split>,
}

fn definition(f: &Fixture) -> SplitDefinition {
    SplitDefinition {
        name: "Original cash partitions".into(),
        accounts: f.definition.accounts.clone(),
        splits: f
            .definition
            .assignments
            .iter()
            .map(|&(digest, index, activity)| {
                let movement = f
                    .roll
                    .movements
                    .iter()
                    .find(|m| m.entry_digest == digest && m.leg_index == index)
                    .unwrap();
                (
                    digest,
                    index,
                    "Documented classification".into(),
                    vec![(activity, movement.debits.max(movement.credits))],
                )
            })
            .collect(),
    }
}

fn definition_bytes(d: &SplitDefinition) -> Vec<u8> {
    let mut w = Writer::default();
    w.bytes(b"fa:cash-flow-split-definition:v1")
        .bytes(d.name.as_bytes())
        .count(d.accounts.len());
    for account in &d.accounts {
        w.u128(*account);
    }
    w.count(d.splits.len());
    for (digest, leg, reason, portions) in &d.splits {
        w.fixed(digest)
            .u32(*leg)
            .bytes(reason.as_bytes())
            .count(portions.len());
        for (activity, amount) in portions {
            w.u8(*activity).i128(*amount);
        }
    }
    w.buf
}

fn split_output(ledger: &[u8], d: &SplitDefinition, units: &[Unit]) -> Vec<u8> {
    let mut w = Writer::default();
    w.bytes(b"fa:cash-flow-split:v1")
        .bytes(ledger)
        .bytes(&definition_bytes(d))
        .count(units.len());
    for (unit, opening, sections, change, closing) in units {
        w.u32(*unit).i128(*opening);
        for section in sections {
            for amount in section {
                w.i128(*amount);
            }
        }
        w.i128(*change).i128(*closing);
    }
    w.buf
}

fn split_certificate(source: &[u8], definition: &[u8], output: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let mut w = Writer::default();
    w.bytes(b"fa:cash-flow-split-certificate:v1")
        .bytes(source)
        .bytes(definition)
        .bytes(output);
    sealed(w, b"fa:cash-flow-split-certificate-digest:v1")
}

fn split_bundle(
    f: &Fixture,
    d: &SplitDefinition,
    units: &[Unit],
) -> (Vec<u8>, [u8; 32], Vec<u8>, [u8; 32]) {
    let (roll_bundle, roll_pin) = wrap(&f.native, &f.roll);
    let output = split_output(&ledger_bytes(&f.roll), d, units);
    let (outer, pin) = split_certificate(certificate(&roll_bundle), &definition_bytes(d), &output);
    (
        replace_certificate(&roll_bundle, &outer),
        pin,
        output,
        roll_pin,
    )
}

#[test]
fn split_loan_and_partial_internal_transfer_replay_original_legs_above_float_precision() {
    let k = (1i128 << 55) + 1;
    let f = single_entry(
        &[
            leg("1000", false, 110 * k),
            leg("1100", true, 50 * k),
            leg("3000", true, 50 * k),
            leg("7000", true, 10 * k),
        ],
        &["1000", "1100"],
        &[(0, 0), (1, 4)],
    );
    let mut d = definition(&f);
    let cash = d.splits.iter_mut().find(|split| split.1 == 0).unwrap();
    cash.2 = "Interest, principal and internal transfer".into();
    cash.3 = vec![(0, 10 * k), (2, 50 * k), (4, 50 * k)];
    let units = vec![
        (0, 0, [[0; 3]; 4], 0, 0),
        (
            1,
            0,
            [[0, 10 * k, -10 * k], [0; 3], [0, 50 * k, -50 * k], [0; 3]],
            -60 * k,
            -60 * k,
        ),
    ];
    let (bundle, pin, expected, roll_pin) = split_bundle(&f, &d, &units);
    let actual = check(&f, &bundle, &pin).unwrap();
    assert_eq!(actual.output, expected);
    assert_eq!(actual.certificate_digest, pin);
    assert_eq!(actual.unit_universe_source, "authenticated-registry");
    assert!(actual.cash_flow.is_none());
    let split = actual.split_cash_flow.unwrap();
    assert_eq!(split.source_certificate_digest, roll_pin);
    assert_eq!(
        split.ledger.lines.len(),
        2,
        "portions never become synthetic journal legs"
    );
    assert_eq!(split.definition.splits.len(), 2);
    assert_eq!(
        split
            .definition
            .splits
            .iter()
            .map(|s| s.portions.len())
            .sum::<usize>(),
        4
    );
    assert_eq!(
        (
            split.units[1].operating.outflows,
            split.units[1].financing.outflows
        ),
        (10 * k, 50 * k)
    );
    assert_eq!(split.units[1].closing, -60 * k);
    assert_eq!(split.units[0].closing, 0);
    assert!(check(&f, &bundle, &roll_pin).is_err());
    assert!(check(&f, &bundle, &f.roll.source_certificate_digest).is_err());
}

#[test]
fn split_history_keeps_gross_sections_overdraft_and_historical_zero_cells() {
    for (known_at, opening) in [(12, 80), (13, 89)] {
        let f = fixture(known_at, 10, 20, false);
        let d = definition(&f);
        let (bundle, pin, expected, _) = split_bundle(&f, &d, &expected_units(opening));
        let actual = check(&f, &bundle, &pin).unwrap();
        assert_eq!(actual.output, expected);
        let split = actual.split_cash_flow.unwrap();
        assert_eq!(split.ledger.lines.len(), 8);
        assert_eq!(split.ledger.cells.len(), 6);
        assert_eq!(split.units.len(), 2);
        assert_eq!(
            (split.units[1].opening, split.units[1].closing),
            (opening, opening + 43)
        );
        assert_eq!(
            (
                split.units[1].operating.inflows,
                split.units[1].operating.outflows
            ),
            (40, 10)
        );
        assert!(
            split
                .ledger
                .lines
                .iter()
                .all(|l| (10..=20).contains(&l.effective_day) && l.recorded_seq <= 10)
        );
    }
    let f = fixture(12, 21, 30, false);
    let (bundle, pin, expected, _) = split_bundle(&f, &definition(&f), &zero_units(123));
    let actual = check(&f, &bundle, &pin).unwrap();
    assert_eq!(actual.output, expected);
    let split = actual.split_cash_flow.unwrap();
    assert!(split.ledger.lines.is_empty());
    assert!(split.definition.splits.is_empty());
    assert_eq!((split.units[1].opening, split.units[1].closing), (123, 123));
}

#[test]
fn split_repaired_hashes_cannot_hide_changed_stock_ledger_reasons_or_partitions() {
    let f = fixture(12, 10, 20, false);
    let d = definition(&f);
    let (bundle, _, output, _) = split_bundle(&f, &d, &expected_units(80));
    let (roll_bundle, _) = wrap(&f.native, &f.roll);
    let source = certificate(&roll_bundle);
    for case in 0..5 {
        let mut forged_output = output.clone();
        let mut forged_definition = d.clone();
        match case {
            0 => *forged_output.last_mut().unwrap() ^= 1,
            1 => {
                let mut ledger = ledger_bytes(&f.roll);
                *ledger.last_mut().unwrap() ^= 1;
                forged_output = split_output(&ledger, &d, &expected_units(80));
            }
            2 => {
                forged_definition.splits[0].3[0].1 += 1;
                forged_output = split_output(
                    &ledger_bytes(&f.roll),
                    &forged_definition,
                    &expected_units(80),
                );
            }
            3 => forged_definition.splits[0].2 = "A changed judgment".into(),
            4 => {
                let mut units = expected_units(80);
                units[1].2[0][0] += 1;
                units[1].2[0][1] += 1;
                forged_output = split_output(&ledger_bytes(&f.roll), &d, &units);
            }
            _ => unreachable!(),
        }
        let (outer, pin) = split_certificate(
            source,
            &definition_bytes(&forged_definition),
            &forged_output,
        );
        assert!(
            check(&f, &replace_certificate(&bundle, &outer), &pin).is_err(),
            "forgery {case}"
        );
    }
    // A self-consistent change of professional judgment needs the recipient's
    // new outer pin. The proof does not pretend to judge economic treatment.
    let mut changed = d;
    changed.splits[0].2 = "Different approved documentation".into();
    let (old, old_pin, _, _) = split_bundle(&f, &definition(&f), &expected_units(80));
    let (new, new_pin, _, _) = split_bundle(&f, &changed, &expected_units(80));
    check(&f, &new, &new_pin).unwrap();
    assert!(check(&f, &new, &old_pin).is_err());
    assert_ne!(old, new);
}

#[test]
fn split_coverage_positive_portions_and_canonical_order_are_required() {
    let f = fixture(12, 10, 20, false);
    for case in 0..15 {
        let mut d = definition(&f);
        match case {
            0 => {
                d.accounts.pop();
            }
            1 => {
                d.accounts.push(account_id("4000"));
                d.accounts.sort_unstable();
            }
            2 => d.accounts.reverse(),
            3 => d.accounts[1] = d.accounts[0],
            4 => {
                d.splits.pop();
            }
            5 => d.splits[1] = d.splits[0].clone(),
            6 => d.splits.reverse(),
            7 => {
                d.splits[0].1 = 999;
                d.splits.sort_by_key(|s| (s.0, s.1));
            }
            8 => d.name = " \t".into(),
            9 => d.splits[0].2 = " \t".into(),
            10 => d.splits[0].3.clear(),
            11 => d.splits[0].3[0].1 = 0,
            12 => d.splits[0].3[0].1 = -1,
            13 => d.splits[0].3[0].0 = 5,
            14 => {
                let duplicate = d.splits[0].3[0];
                d.splits[0].3.push(duplicate);
            }
            _ => unreachable!(),
        }
        let (bundle, pin, _, _) = split_bundle(&f, &d, &expected_units(80));
        assert!(
            check(&f, &bundle, &pin).is_err(),
            "malformed partition {case}"
        );
    }
    let f = single_entry(
        &[leg("1000", true, 10), leg("4000", false, 10)],
        &["1000"],
        &[(0, 0)],
    );
    let mut d = definition(&f);
    d.splits[0].3 = vec![(2, 5), (0, 5)];
    let units = vec![
        (0, 0, [[0; 3]; 4], 0, 0),
        (1, 0, [[5, 0, 5], [0; 3], [5, 0, 5], [0; 3]], 10, 10),
    ];
    let (bundle, pin, _, _) = split_bundle(&f, &d, &units);
    assert!(check(&f, &bundle, &pin).is_err());
}

#[test]
fn split_transfer_portions_require_distinct_accounts_same_entry_and_same_native_unit() {
    let f = single_entry(
        &[leg("1000", true, 10), leg("1000", false, 10)],
        &["1000"],
        &[(0, 0), (1, 0)],
    );
    let mut d = definition(&f);
    let (bundle, pin, _, _) = split_bundle(&f, &d, &zero_units(0));
    check(&f, &bundle, &pin).unwrap();
    for split in &mut d.splits {
        split.3[0].0 = 4;
    }
    let (bundle, pin, _, _) = split_bundle(&f, &d, &zero_units(0));
    assert!(check(&f, &bundle, &pin).is_err());

    let mut other_cash = leg("1100", false, 10);
    other_cash.unit = 0;
    let mut other_counterpart = leg("4000", true, 10);
    other_counterpart.unit = 0;
    let f = single_entry(
        &[
            leg("1000", true, 10),
            leg("4000", false, 10),
            other_cash,
            other_counterpart,
        ],
        &["1000", "1100"],
        &[(0, 0), (2, 0)],
    );
    let mut d = definition(&f);
    let units = vec![
        (0, 0, [[0, 10, -10], [0; 3], [0; 3], [0; 3]], -10, -10),
        (1, 0, [[10, 0, 10], [0; 3], [0; 3], [0; 3]], 10, 10),
    ];
    let (bundle, pin, _, _) = split_bundle(&f, &d, &units);
    check(&f, &bundle, &pin).unwrap();
    for split in &mut d.splits {
        split.3[0].0 = 4;
    }
    let (bundle, pin, _, _) = split_bundle(&f, &d, &units);
    assert!(check(&f, &bundle, &pin).is_err());

    let f = fixture(12, 10, 20, false);
    let mut d = definition(&f);
    // A receipt in one original entry cannot cancel a transfer in another.
    for split in &mut d.splits {
        split.3[0].0 = 4;
    }
    let (bundle, pin, _, _) = split_bundle(&f, &d, &expected_units(80));
    assert!(check(&f, &bundle, &pin).is_err());
}

#[test]
fn split_framing_bounds_and_source_composition_fail_closed() {
    let f = fixture(12, 10, 20, false);
    let d = definition(&f);
    let (bundle, pin, output, _) = split_bundle(&f, &d, &expected_units(80));
    let outer = certificate(&bundle);
    for cut in [0, 1, 4, 32, outer.len() / 2, outer.len() - 1] {
        assert!(check(&f, &replace_certificate(&bundle, &outer[..cut]), &pin).is_err());
    }
    let (roll_bundle, _) = wrap(&f.native, &f.roll);
    for case in 0..3 {
        let mut w = Writer::default();
        w.bytes(b"fa:cash-flow-split-definition:v1")
            .bytes(b"Bounded");
        if case > 0 {
            w.count(1).u128(account_id("1000"));
        }
        if case > 1 {
            w.count(1).fixed(&[1; 32]).u32(0).bytes(b"Reason");
        }
        w.u32(u32::MAX);
        let (bad, pin) = split_certificate(certificate(&roll_bundle), &w.buf, &output);
        assert!(check(&f, &replace_certificate(&bundle, &bad), &pin).is_err());
    }
    let mut trailing = Writer::default();
    trailing.fixed(&outer[..outer.len() - 32]).u8(0);
    let (bad, pin) = sealed(trailing, b"fa:cash-flow-split-certificate-digest:v1");
    assert!(check(&f, &replace_certificate(&bundle, &bad), &pin).is_err());
    let (direct_bundle, _, _, _) = direct(&f, &f.definition, &expected_units(80));
    for source in [certificate(&f.native), certificate(&direct_bundle), outer] {
        let (bad, pin) = split_certificate(source, &definition_bytes(&d), &output);
        assert!(check(&f, &replace_certificate(&bundle, &bad), &pin).is_err());
    }
}

const COUNTER_LEGS: &str = "divided by the amounts of the counterpart legs";
const ACCOUNT_RULES: &str = "every counterpart account has this activity";

/// A policy over a split source, with every hash recomputed.
fn divided_policy_bundle(
    f: &Fixture,
    d: &SplitDefinition,
    policy: &Policy,
    decisions: &[Decision],
    units: &[Unit],
) -> (Vec<u8>, [u8; 32], Vec<u8>, [u8; 32]) {
    let (split_bundle, split_pin, split_output, _) = split_bundle(f, d, units);
    let mut w = Writer::default();
    w.bytes(b"fa:cash-flow-policy-certificate:v2")
        .bytes(certificate(&split_bundle))
        .bytes(&policy_bytes(policy));
    write_decisions(&mut w, decisions);
    let (outer, pin) = sealed(w, b"fa:cash-flow-policy-certificate-digest:v2");
    let mut output = Writer::default();
    output
        .bytes(b"fa:policy-cash-flow:v2")
        .bytes(&policy_bytes(policy))
        .bytes(&split_output);
    write_decisions(&mut output, decisions);
    (
        replace_certificate(&split_bundle, &outer),
        pin,
        output.buf,
        split_pin,
    )
}

/// Cash leaves for a repayment (financing) and its interest (operating).
fn loan_policy(f: &Fixture) -> Policy {
    let mut rules = vec![(account_id("3000"), 2), (account_id("7000"), 0)];
    rules.sort_unstable();
    Policy {
        name: "Original cash partitions".into(),
        accounts: f.definition.accounts.clone(),
        rules,
        overrides: vec![],
    }
}

fn paid(operating: i128, financing: i128) -> Vec<Unit> {
    let total = -(operating + financing);
    vec![
        (0, 0, [[0; 3]; 4], 0, 0),
        (
            1,
            0,
            [
                [0, operating, -operating],
                [0; 3],
                [0, financing, -financing],
                [0; 3],
            ],
            total,
            total,
        ),
    ]
}

#[test]
fn a_policy_divides_one_cash_leg_by_its_counterpart_legs_and_binds_the_derivation() {
    // Principal in two legs, interest in one: 60 + 40 and 10.
    let f = single_entry(
        &[
            leg("3000", true, 60),
            leg("7000", true, 10),
            leg("3000", true, 40),
            leg("1000", false, 110),
        ],
        &["1000"],
        &[(3, 0)],
    );
    let digest = f.definition.assignments[0].0;
    let divided = |operating, financing| {
        let mut d = definition(&f);
        d.splits[0].2 = COUNTER_LEGS.into();
        d.splits[0].3 = vec![(0, operating), (2, financing)];
        d
    };
    let policy = loan_policy(&f);
    let decisions = [(digest, 3, 0, 3), (digest, 3, 2, 3)];
    let d = divided(10, 100);
    let (bundle, pin, expected, split_pin) =
        divided_policy_bundle(&f, &d, &policy, &decisions, &paid(10, 100));
    let actual = check(&f, &bundle, &pin).unwrap();
    assert_eq!(actual.output, expected);
    assert_eq!(actual.certificate_digest, pin);
    assert!(actual.cash_flow.is_none());
    let cash = actual.split_cash_flow.unwrap();
    assert_eq!(
        (
            cash.units[1].operating.outflows,
            cash.units[1].financing.outflows
        ),
        (10, 100)
    );
    let verified = cash.policy.unwrap();
    assert_eq!(verified.source_certificate_digest, split_pin);
    assert_eq!(verified.decisions.len(), 2);
    assert!(verified.decisions.iter().all(|d| d.basis as u8 == 3));
    assert!(
        check(&f, &bundle, &split_pin).is_err(),
        "portions that add up do not prove which policy produced them"
    );

    // Another partition of the same payment adds up just as well.
    let (bundle, pin, _, _) =
        divided_policy_bundle(&f, &divided(20, 90), &policy, &decisions, &paid(20, 90));
    let error = check(&f, &bundle, &pin).unwrap_err();
    assert_eq!(error.predicate, "cash_flow_policy_derivation");

    for case in 0..5 {
        let (mut d, mut policy) = (divided(10, 100), policy.clone());
        let mut decisions = decisions.to_vec();
        match case {
            0 => d.splits[0].2 = "Interest and principal".into(),
            1 => decisions[1].3 = 0,
            2 => decisions.reverse(),
            // One activity for both accounts leaves nothing to divide.
            3 => {
                for rule in &mut policy.rules {
                    rule.1 = 2;
                }
            }
            4 => policy.rules.truncate(1),
            _ => unreachable!(),
        }
        let (bundle, pin, _, _) =
            divided_policy_bundle(&f, &d, &policy, &decisions, &paid(10, 100));
        assert!(check(&f, &bundle, &pin).is_err(), "accepted case {case}");
    }

    // An override still settles the whole leg, and its reason says so. With
    // nothing divided, the report keeps the whole-leg format.
    let mut overridden = policy.clone();
    overridden.overrides = vec![(digest, 3, 2)];
    let whole = Definition {
        assignments: vec![(digest, 3, 2)],
        name: policy.name.clone(),
        accounts: policy.accounts.clone(),
    };
    let (bundle, pin, expected, _) =
        policy_bundle(&f, &whole, &overridden, &[(digest, 3, 2, 1)], &paid(0, 110));
    assert_eq!(check(&f, &bundle, &pin).unwrap().output, expected);
    let mut d = divided(10, 100);
    d.splits[0].2 = "explicit override in the policy".into();
    d.splits[0].3 = vec![(2, 110)];
    let (bundle, pin, _, _) =
        divided_policy_bundle(&f, &d, &overridden, &[(digest, 3, 2, 1)], &paid(0, 110));
    assert!(
        check(&f, &bundle, &pin).is_err(),
        "one policy answer has one format"
    );
}

#[test]
fn counterparts_that_do_not_settle_the_division_need_an_explicit_decision() {
    // A withheld amount stands on the cash side; two accounts share the payment.
    for (legs, cash, splits) in [
        (
            vec![
                leg("3000", true, 100),
                leg("7000", true, 10),
                leg("7000", false, 4),
                leg("1000", false, 106),
            ],
            vec!["1000"],
            vec![(3, vec![(0, 6), (2, 100)])],
        ),
        (
            vec![
                leg("3000", true, 100),
                leg("7000", true, 10),
                leg("1000", false, 100),
                leg("1100", false, 10),
            ],
            vec!["1000", "1100"],
            vec![(2, vec![(2, 100)]), (3, vec![(0, 10)])],
        ),
    ] {
        let activities: Vec<_> = splits.iter().map(|(ordinal, _)| (*ordinal, 0)).collect();
        let f = single_entry(&legs, &cash, &activities);
        let digest = f.definition.assignments[0].0;
        let mut d = definition(&f);
        let mut decisions = Vec::new();
        for (split, (ordinal, portions)) in d.splits.iter_mut().zip(splits) {
            split.2 = COUNTER_LEGS.into();
            split.3 = portions;
            decisions.extend(
                split
                    .3
                    .iter()
                    .map(|&(activity, _)| (digest, ordinal, activity, 3)),
            );
        }
        let operating = if cash.len() == 1 { 6 } else { 10 };
        let (bundle, pin, _, _) =
            divided_policy_bundle(&f, &d, &loan_policy(&f), &decisions, &paid(operating, 100));
        let error = check(&f, &bundle, &pin).unwrap_err();
        assert_eq!(error.predicate, "cash_flow_policy", "{error:?}");
    }

    // The counterparts add up to the first cash leg, and overrides settle the
    // two others. The first still has to be decided by hand.
    let f = single_entry(
        &[
            leg("1000", false, 110),
            leg("1100", false, 50),
            leg("1000", true, 50),
            leg("3000", true, 100),
            leg("7000", true, 10),
        ],
        &["1000", "1100"],
        &[(0, 0), (1, 1), (2, 1)],
    );
    let digest = f.definition.assignments[0].0;
    let mut d = definition(&f);
    d.splits[0].2 = COUNTER_LEGS.into();
    d.splits[0].3 = vec![(0, 10), (2, 100)];
    for split in &mut d.splits[1..] {
        split.2 = "explicit override in the policy".into();
    }
    // The two overridden legs are 50 in and 50 out of one activity in one
    // entry, so they leave no turnover there.
    let units = paid(10, 100);
    let (split, split_pin, _, _) = split_bundle(&f, &d, &units);
    check(&f, &split, &split_pin).expect("the portions add up by themselves");
    let mut policy = loan_policy(&f);
    policy.overrides = vec![(digest, 1, 1), (digest, 2, 1)];
    let decisions = [
        (digest, 0, 0, 3),
        (digest, 0, 2, 3),
        (digest, 1, 1, 1),
        (digest, 2, 1, 1),
    ];
    let (bundle, pin, _, _) = divided_policy_bundle(&f, &d, &policy, &decisions, &units);
    let error = check(&f, &bundle, &pin).unwrap_err();
    assert_eq!(error.predicate, "cash_flow_policy", "{error:?}");
}

#[test]
fn a_policy_version_names_its_source_and_a_whole_leg_policy_keeps_version_one() {
    let f = fixture(12, 10, 20, false);
    let mut d = definition(&f);
    d.name = f.policy.name.clone();
    for (split, decision) in d.splits.iter_mut().zip(&f.decisions) {
        split.2 = if decision.3 == 2 {
            "transfer between the selected cash accounts".into()
        } else {
            ACCOUNT_RULES.into()
        };
    }
    let (bundle, pin, _, _) =
        divided_policy_bundle(&f, &d, &f.policy, &f.decisions, &expected_units(80));
    let error = check(&f, &bundle, &pin).unwrap_err();
    assert_eq!(error.predicate, "cash_flow_policy_derivation");

    let (split, _, _, _) = split_bundle(&f, &d, &expected_units(80));
    let (direct, _, _, _) = direct(&f, &f.definition, &expected_units(80));
    for (version, source) in [(1, &split), (2, &direct)] {
        let mut w = Writer::default();
        w.bytes(format!("fa:cash-flow-policy-certificate:v{version}").as_bytes())
            .bytes(certificate(source))
            .bytes(&policy_bytes(&f.policy));
        write_decisions(&mut w, &f.decisions);
        let (outer, pin) = sealed(
            w,
            format!("fa:cash-flow-policy-certificate-digest:v{version}").as_bytes(),
        );
        let error = check(&f, &replace_certificate(source, &outer), &pin).unwrap_err();
        assert_eq!(error.predicate, "supported_report", "version {version}");
    }
}
