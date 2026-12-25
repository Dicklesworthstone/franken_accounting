//! Reproduce policy decisions from every nonzero original counterpart leg.
//! A matching cash total does not prove that the declared policy produced it.

use super::{
    CashFlowActivity, CashFlowAssignment, CashFlowDefinition, MAX_ACCOUNTS, MAX_LINES,
    VerifiedGeneralLedger, accounts, add_size, assignment_key, assignments, body,
    recognizes_format, writer,
};
use crate::codec::{Reader, Writer};
use crate::envelope::{KIND_ENTRY, LeafEnvelope, Leg};
use crate::report::cash_flow_split::{
    self, CashFlowLegSplit, CashFlowPortion, CashFlowSplitDefinition,
};
use crate::report::metadata::Schema;
use crate::report::{MAX_REPORT_BUNDLE_BYTES, ReportError, failed, text};
use std::collections::{BTreeMap, BTreeSet};

const FORMAT: &[u8] = b"fa:cash-flow-policy-certificate:v1";
const DIGEST_DOMAIN: &[u8] = b"fa:cash-flow-policy-certificate-digest:v1";
const POLICY_FORMAT: &[u8] = b"fa:cash-flow-policy:v1";
const OUTPUT_FORMAT: &[u8] = b"fa:policy-cash-flow:v1";
/// A policy that divides at least one cash leg wraps a split certificate.
const DIVIDED_FORMAT: &[u8] = b"fa:cash-flow-policy-certificate:v2";
const DIVIDED_DIGEST_DOMAIN: &[u8] = b"fa:cash-flow-policy-certificate-digest:v2";
const DIVIDED_OUTPUT_FORMAT: &[u8] = b"fa:policy-cash-flow:v2";
const MAX_POLICY_BYTES: usize = 16 * 1024 * 1024;
const MAX_SOURCE_LEGS: usize = 1_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CashFlowAccountRule {
    pub account_id: u128,
    pub activity: CashFlowActivity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CashFlowDecisionBasis {
    AccountRules = 0,
    ExplicitOverride = 1,
    InternalTransfer = 2,
    /// One cash leg divided by the amounts of its counterpart legs.
    CounterLegs = 3,
}

impl CashFlowDecisionBasis {
    /// The reason a divided report must record for a leg decided this way.
    fn reason(self) -> &'static str {
        match self {
            Self::AccountRules => "every counterpart account has this activity",
            Self::ExplicitOverride => "explicit override in the policy",
            Self::InternalTransfer => "transfer between the selected cash accounts",
            Self::CounterLegs => "divided by the amounts of the counterpart legs",
        }
    }
}

/// One decision per cash leg, or per portion of a leg divided by its
/// counterparts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CashFlowPolicyDecision {
    pub entry_digest: [u8; 32],
    pub leg_index: u32,
    pub activity: CashFlowActivity,
    pub basis: CashFlowDecisionBasis,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CashFlowPolicy {
    pub name: String,
    pub cash_accounts: Vec<u128>,
    pub account_rules: Vec<CashFlowAccountRule>,
    pub overrides: Vec<CashFlowAssignment>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCashFlowPolicy {
    /// The cash certificate whose classifications these decisions derive.
    pub source_certificate_digest: [u8; 32],
    pub policy: CashFlowPolicy,
    pub decisions: Vec<CashFlowPolicyDecision>,
}

pub(in crate::report) struct Certificate<'a> {
    pub source: &'a [u8],
    pub policy: CashFlowPolicy,
    policy_bytes: &'a [u8],
    pub decisions: Vec<CashFlowPolicyDecision>,
    pub digest: [u8; 32],
    divided: bool,
}

/// The wrapped cash computation, after its own replay.
pub(in crate::report) struct Source<'a> {
    pub ledger: &'a VerifiedGeneralLedger,
    pub classified: Classified<'a>,
    pub digest: [u8; 32],
    pub output: &'a [u8],
}

pub(in crate::report) enum Classified<'a> {
    Whole(&'a CashFlowDefinition),
    Divided(&'a CashFlowSplitDefinition),
}

pub(in crate::report) fn recognizes(bytes: &[u8]) -> bool {
    recognizes_format(bytes, FORMAT) || recognizes_format(bytes, DIVIDED_FORMAT)
}

fn invalid(message: &'static str) -> ReportError {
    failed("cash_flow_policy", message)
}

fn read_policy(bytes: &[u8]) -> Result<CashFlowPolicy, ReportError> {
    let mut r = Reader::new(bytes);
    if r.bytes(64, "cash.policy_format")? != POLICY_FORMAT {
        return Err(invalid("unsupported cash policy format"));
    }
    let name = text(&mut r, 256, "cash.policy_name")?.to_string();
    let cash_accounts = accounts(&mut r)?;
    let count = r.count(MAX_ACCOUNTS, 17, "cash.account_rules")?;
    let mut account_rules = Vec::with_capacity(count);
    for _ in 0..count {
        let account_id = r.u128("cash.rule_account")?;
        let activity = CashFlowActivity::read(&mut r)?;
        if activity == CashFlowActivity::InternalTransfer
            || cash_accounts.binary_search(&account_id).is_ok()
        {
            return Err(invalid(
                "cash policy cannot use a cash account or internal-transfer activity as a counterpart rule",
            ));
        }
        account_rules.push(CashFlowAccountRule {
            account_id,
            activity,
        });
    }
    let overrides = assignments(&mut r)?;
    r.finish("cash policy")?;
    if name.trim().is_empty()
        || !account_rules
            .windows(2)
            .all(|p| p[0].account_id < p[1].account_id)
    {
        return Err(invalid(
            "cash policy name or counterpart-rule order is invalid",
        ));
    }
    Ok(CashFlowPolicy {
        name,
        cash_accounts,
        account_rules,
        overrides,
    })
}

pub(in crate::report) fn decode(bytes: &[u8]) -> Result<Certificate<'_>, ReportError> {
    let divided = recognizes_format(bytes, DIVIDED_FORMAT);
    let (mut r, digest) = if divided {
        body(bytes, DIVIDED_FORMAT, DIVIDED_DIGEST_DOMAIN)?
    } else {
        body(bytes, FORMAT, DIGEST_DOMAIN)?
    };
    let source = r.bytes(MAX_REPORT_BUNDLE_BYTES, "cash.policy_source")?;
    let supported = if divided {
        cash_flow_split::recognizes(source)
    } else {
        super::recognizes(source)
    };
    if !supported {
        return Err(failed(
            "supported_report",
            "cash policy requires a direct cash-flow source, or a split source when it divides a leg",
        ));
    }
    let policy_bytes = r.bytes(MAX_POLICY_BYTES, "cash.policy")?;
    let policy = read_policy(policy_bytes)?;
    let count = r.count(MAX_LINES, 38, "cash.decisions")?;
    let mut decisions = Vec::with_capacity(count);
    for _ in 0..count {
        decisions.push(CashFlowPolicyDecision {
            entry_digest: r.fixed("cash.decision_entry")?,
            leg_index: r.u32("cash.decision_leg")?,
            activity: CashFlowActivity::read(&mut r)?,
            basis: match r.u8("cash.decision_basis")? {
                0 => CashFlowDecisionBasis::AccountRules,
                1 => CashFlowDecisionBasis::ExplicitOverride,
                2 => CashFlowDecisionBasis::InternalTransfer,
                3 if divided => CashFlowDecisionBasis::CounterLegs,
                _ => return Err(invalid("unknown cash decision basis")),
            },
        });
    }
    r.finish("cash policy certificate")?;
    let key =
        |d: &CashFlowPolicyDecision| (d.entry_digest, d.leg_index, divided.then_some(d.activity));
    if !decisions.windows(2).all(|p| key(&p[0]) < key(&p[1])) {
        return Err(invalid(
            "cash policy decisions repeat a leg or portion or are unordered",
        ));
    }
    Ok(Certificate {
        source,
        policy,
        policy_bytes,
        decisions,
        digest,
        divided,
    })
}

/// One nonzero leg of the complete entry, in the unit of its cash line.
#[derive(Clone, Copy)]
struct SourceLeg {
    account: u128,
    debit: bool,
    amount: i128,
}

#[derive(Default)]
struct Group {
    cash: Vec<(u32, SourceLeg)>,
    counterparts: Vec<SourceLeg>,
}

fn automatic(
    group: &Group,
    rules: &BTreeMap<u128, CashFlowActivity>,
) -> Option<(CashFlowActivity, CashFlowDecisionBasis)> {
    let Some(counterpart) = group.counterparts.first() else {
        let accounts: BTreeSet<_> = group.cash.iter().map(|(_, leg)| leg.account).collect();
        return (accounts.len() >= 2).then_some((
            CashFlowActivity::InternalTransfer,
            CashFlowDecisionBasis::InternalTransfer,
        ));
    };
    let first = *rules.get(&counterpart.account)?;
    group
        .counterparts
        .iter()
        .all(|leg| rules.get(&leg.account) == Some(&first))
        .then_some((first, CashFlowDecisionBasis::AccountRules))
}

/// One cash leg whose counterparts all stand opposite it and have several
/// activities: each activity receives exactly its own legs. A counterpart on
/// the cash side, a second cash leg, an unmapped account or counterparts that
/// do not add up to the cash leg need an explicit decision.
fn divide(group: &Group, rules: &BTreeMap<u128, CashFlowActivity>) -> Option<Vec<CashFlowPortion>> {
    let [(_, cash)] = group.cash.as_slice() else {
        return None;
    };
    let mut sums: BTreeMap<CashFlowActivity, i128> = BTreeMap::new();
    for leg in &group.counterparts {
        if leg.debit == cash.debit {
            return None;
        }
        let sum = sums.entry(*rules.get(&leg.account)?).or_default();
        *sum = sum.checked_add(leg.amount)?;
    }
    let total = sums
        .values()
        .try_fold(0i128, |total, amount| total.checked_add(*amount))?;
    (sums.len() >= 2 && total == cash.amount).then(|| {
        sums.into_iter()
            .map(|(activity, amount)| CashFlowPortion { activity, amount })
            .collect()
    })
}

/// The split definition that decided portions must have produced.
fn splits(decided: &[(CashFlowPolicyDecision, i128)]) -> Vec<CashFlowLegSplit> {
    decided
        .chunk_by(|(a, _), (b, _)| (a.entry_digest, a.leg_index) == (b.entry_digest, b.leg_index))
        .map(|leg| CashFlowLegSplit {
            entry_digest: leg[0].0.entry_digest,
            leg_index: leg[0].0.leg_index,
            reason: leg[0].0.basis.reason().into(),
            portions: leg
                .iter()
                .map(|(decision, amount)| CashFlowPortion {
                    activity: decision.activity,
                    amount: *amount,
                })
                .collect(),
        })
        .collect()
}

pub(in crate::report) fn replay(
    certificate: &Certificate<'_>,
    source: &Source<'_>,
    schema: &Schema,
    envelopes: &[LeafEnvelope],
    legs: &[Vec<Leg>],
    by_digest: &BTreeMap<[u8; 32], usize>,
) -> Result<(VerifiedCashFlowPolicy, Vec<u8>), ReportError> {
    let policy = &certificate.policy;
    let ledger = source.ledger;
    let (name, cash_accounts) = match source.classified {
        Classified::Whole(definition) => (&definition.name, &definition.cash_accounts),
        Classified::Divided(definition) => (&definition.name, &definition.cash_accounts),
    };
    if policy.name != *name || policy.cash_accounts != *cash_accounts {
        return Err(invalid("policy and cash definition scope disagree"));
    }
    for rule in &policy.account_rules {
        // An account that became a summary keeps its entries, and its rule.
        if !schema.accounts.get(&rule.account_id).is_some_and(|a| {
            (a.is_leaf || schema.promoted_accounts.contains(&rule.account_id))
                && (1..=5).contains(&a.account_type)
        }) {
            return Err(invalid(
                "every counterpart rule must name an existing historical monetary leaf, including unused rules",
            ));
        }
    }
    let cash: BTreeSet<_> = policy.cash_accounts.iter().copied().collect();
    let rules: BTreeMap<_, _> = policy
        .account_rules
        .iter()
        .map(|r| (r.account_id, r.activity))
        .collect();
    let mut overrides: BTreeMap<_, _> = policy
        .overrides
        .iter()
        .map(|a| (assignment_key(a), a.activity))
        .collect();
    let mut expected = BTreeMap::new();
    let mut wanted = BTreeSet::new();
    let mut wanted_groups = BTreeSet::new();
    for line in &ledger.lines {
        let cell = &ledger.cells[line.cell_index as usize];
        if expected
            .insert((line.entry_digest, line.leg_index), (line, cell))
            .is_some()
        {
            return Err(invalid("cash ledger repeats a citation"));
        }
        wanted.insert(line.entry_digest);
        wanted_groups.insert((line.entry_digest, cell.unit_id));
    }
    let mut inspected = 0usize;
    let mut groups: BTreeMap<([u8; 32], u32), Group> = BTreeMap::new();
    for digest in wanted {
        let index = *by_digest.get(&digest).ok_or_else(|| {
            invalid("cash entry is absent from the complete authenticated prefix")
        })?;
        let entry = &envelopes[index];
        if entry.kind != KIND_ENTRY
            || entry.book_id != ledger.book_id
            || entry.branch_id != [0; 16]
            || entry.commit_seq > ledger.known_at
            || !(1..=15).contains(&entry.class)
            || entry.class == 2
        {
            return Err(invalid(
                "cash counterpart source has another identity, selection or posting class",
            ));
        }
        for (ordinal, leg) in legs[index].iter().enumerate() {
            if leg.mantissa == 0 || !wanted_groups.contains(&(digest, leg.unit)) {
                continue;
            }
            if leg.mantissa < 0 || inspected == MAX_SOURCE_LEGS {
                return Err(invalid(
                    "cash policy exceeds one million relevant nonzero source legs or contains a negative magnitude",
                ));
            }
            inspected += 1;
            let group = groups.entry((digest, leg.unit)).or_default();
            let source_leg = SourceLeg {
                account: leg.account,
                debit: leg.debit,
                amount: leg.mantissa,
            };
            if !cash.contains(&leg.account) {
                group.counterparts.push(source_leg);
                continue;
            }
            let ordinal = u32::try_from(ordinal)
                .map_err(|_| invalid("cash source leg ordinal exceeds its wire bound"))?;
            let (line, cell) = expected.remove(&(digest, ordinal)).ok_or_else(|| {
                invalid("an original cash leg is absent from the selected ledger")
            })?;
            let (debits, credits) = if leg.debit {
                (leg.mantissa, 0)
            } else {
                (0, leg.mantissa)
            };
            if cell.account_id != leg.account
                || cell.unit_id != leg.unit
                || line.debits != debits
                || line.credits != credits
                || Some(line.effective_day) != entry.effective_day
                || line.recorded_seq != entry.commit_seq
            {
                return Err(invalid(
                    "cash citation differs from its complete original entry payload",
                ));
            }
            group.cash.push((ordinal, source_leg));
        }
    }
    if !expected.is_empty() {
        return Err(invalid("cash policy lacks selected original entry legs"));
    }
    let mut decided = Vec::with_capacity(ledger.lines.len());
    for ((digest, _), group) in groups {
        let inherited = automatic(&group, &rules);
        for &(ordinal, leg) in &group.cash {
            let whole = |activity| {
                vec![CashFlowPortion {
                    activity,
                    amount: leg.amount,
                }]
            };
            let (basis, portions) = match (overrides.remove(&(digest, ordinal)), inherited) {
                (Some(activity), _) => (CashFlowDecisionBasis::ExplicitOverride, whole(activity)),
                (None, Some((activity, basis))) => (basis, whole(activity)),
                (None, None) => (
                    CashFlowDecisionBasis::CounterLegs,
                    divide(&group, &rules).ok_or_else(|| {
                        invalid("counterparts that are unmapped, on the cash side or shared by several cash legs need an explicit cash decision")
                    })?,
                ),
            };
            for portion in portions {
                decided.push((
                    CashFlowPolicyDecision {
                        entry_digest: digest,
                        leg_index: ordinal,
                        activity: portion.activity,
                        basis,
                    },
                    portion.amount,
                ));
            }
        }
    }
    if !overrides.is_empty() {
        return Err(invalid(
            "cash override names a leg outside the selected activity",
        ));
    }
    decided.sort_unstable_by_key(|(d, _)| (d.entry_digest, d.leg_index, d.activity));
    let decisions: Vec<_> = decided.iter().map(|(d, _)| d.clone()).collect();
    let divided = decisions
        .iter()
        .any(|d| d.basis == CashFlowDecisionBasis::CounterLegs);
    let reproduced = divided == certificate.divided
        && decisions == certificate.decisions
        && match source.classified {
            Classified::Whole(definition) => {
                !divided
                    && decisions.len() == definition.assignments.len()
                    && decisions.iter().zip(&definition.assignments).all(|(d, a)| {
                        (d.entry_digest, d.leg_index, d.activity)
                            == (a.entry_digest, a.leg_index, a.activity)
                    })
            }
            Classified::Divided(definition) => divided && splits(&decided) == definition.splits,
        };
    if !reproduced {
        return Err(failed(
            "cash_flow_policy_derivation",
            "original counterparts do not reproduce every declared activity, portion and derivation basis",
        ));
    }
    let format = if divided {
        DIVIDED_OUTPUT_FORMAT
    } else {
        OUTPUT_FORMAT
    };
    let mut size = 4 + format.len();
    add_size(
        &mut size,
        4 + certificate.policy_bytes.len() + 4 + source.output.len() + 4 + decisions.len() * 38,
    )?;
    let mut w = writer(size)?;
    w.bytes(format)
        .bytes(certificate.policy_bytes)
        .bytes(source.output);
    write_decisions(&mut w, &decisions);
    debug_assert_eq!(w.buf.len(), size);
    let verified = VerifiedCashFlowPolicy {
        source_certificate_digest: source.digest,
        policy: policy.clone(),
        decisions,
    };
    Ok((verified, w.buf))
}

fn write_decisions(w: &mut Writer, values: &[CashFlowPolicyDecision]) {
    w.count(values.len());
    for d in values {
        w.fixed(&d.entry_digest)
            .u32(d.leg_index)
            .u8(d.activity as u8)
            .u8(d.basis as u8);
    }
}
