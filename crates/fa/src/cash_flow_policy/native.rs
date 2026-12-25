//! Native classification reads: cash amounts still come from the existing fold.

use asupersync::fs::Vfs;
use fa_journal::KernelError;
use fa_model::{EntryClass, Id128, symbols::label};
use fa_money::Side;
use fa_policy::Capability;
use fgdb_types::{VId, context::PurposeContexts};

use super::*;
use crate::{AsyncBook, GeneralLedger, Outcome, RollForwardRequest};

/// One entry's nonzero legs in one unit.
#[derive(Default)]
struct Group {
    cash: Vec<(u32, SourceLeg)>,
    counterparts: Vec<SourceLeg>,
}

/// What stops the rules from settling a cash line, in the reader's account codes.
fn obstacle(
    group: &Group,
    rules: &BTreeMap<u128, CashFlowActivity>,
    code: impl Fn(u128) -> String,
) -> String {
    let same_side = |leg: &&SourceLeg| group.cash.iter().any(|(_, cash)| cash.side == leg.side);
    if group.counterparts.is_empty() {
        "it moves cash within one account".into()
    } else if let Some(leg) = group
        .counterparts
        .iter()
        .find(|leg| !rules.contains_key(&leg.account))
    {
        format!("account {} has no rule in the policy", code(leg.account))
    } else if group.cash.len() > 1 {
        "several cash lines share counterparts of different activities".into()
    } else if let Some(leg) = group.counterparts.iter().find(same_side) {
        format!(
            "its counterparts have different activities and account {} stands on the cash side",
            code(leg.account)
        )
    } else {
        "its counterparts have different activities and do not add up to the cash line".into()
    }
}

/// The policy's rules do not settle one cash line. The refusal opens the entry
/// and says which decision it waits for.
fn undecided(digest: &[u8; 32], ordinal: u32, unit: u32, obstacle: &str) -> Refusal {
    let entry = fa_journal::evidence::hex(digest);
    let mut refusal = invalid(format!(
        "the policy does not settle cash entry {entry} leg {ordinal} unit {unit}: {obstacle}; an explicit decision is required",
    ));
    refusal.fix = format!(
        "`fa entry show {entry}` shows the entry. Give each of its other accounts a rule in `account_rules`, or class this whole cash line under `overrides` with entry_digest {entry} and leg_index {ordinal}"
    );
    refusal
}

pub(super) struct Resolved {
    pub policy: CashFlowPolicy,
    pub classification: Classification,
    pub decisions: Vec<CashFlowPolicyDecision>,
}

/// Internal-only: ledger must be a current-authorized native read or replay.
/// Its fixed native closure authenticates the historical counterpart payloads.
pub(super) fn resolve<V: Vfs + Clone, B: Vfs + Clone>(
    book: &AsyncBook<V, B>,
    cx: &PurposeContexts,
    ledger: &GeneralLedger,
    policy: &CashFlowPolicy,
) -> Outcome<Resolved> {
    let policy = match normalize(policy) {
        Ok(p) => p,
        Err(e) => return Ok(Err(e)),
    };
    let cash: BTreeSet<_> = policy.cash_accounts.iter().copied().collect();
    if ledger
        .accounts()
        .iter()
        .map(|a| a.id)
        .collect::<BTreeSet<_>>()
        != cash
    {
        return Ok(Err(invalid(
            "policy cash designations differ from the native cash selection",
        )));
    }
    let query = cx.query();
    query.checkpoint().map_err(BookError::Context)?;
    let result = query.with_restriction(|| -> Result<Resolved, Error> {
        let chart = fa_journal::chart::read_at(&book.db, book.context(), ledger.known_at()).map_err(BookError::from)?;
        for rule in &policy.account_rules {
            query.checkpoint().map_err(BookError::Context)?;
            // An account that became a summary keeps its entries, and its rule.
            if !chart.accounts().get(&VId(rule.account_id)).is_some_and(|a| {
                (a.is_leaf || chart.is_promoted(a.vid)) && (1..=5).contains(&a.account_type)
            }) {
                return Err(invalid(format!("policy counterpart {:032x} is not a historical monetary leaf", rule.account_id)).into());
            }
        }
        let rules: BTreeMap<_, _> = policy.account_rules.iter().map(|r| (r.account_id, r.activity)).collect();
        let mut overrides: BTreeMap<_, _> = policy.overrides.iter()
            .map(|a| ((a.entry_digest, a.leg_index), a.activity)).collect();
        let mut expected = BTreeMap::new();
        let mut wanted = BTreeSet::new();
        let mut wanted_groups = BTreeSet::new();
        for (i, line) in ledger.lines().iter().enumerate() {
            if i % 256 == 0 { query.checkpoint().map_err(BookError::Context)?; }
            let cell = ledger.cells().get(line.cell_index as usize)
                .ok_or_else(|| invalid("native policy cash leg has no cell"))?;
            if expected.insert((line.entry_digest, line.leg_index), (line, cell)).is_some() {
                return Err(invalid("native cash selection repeats a leg").into());
            }
            wanted.insert(line.entry_digest);
            wanted_groups.insert((line.entry_digest, cell.unit_id));
        }
        let mut seen = BTreeSet::new();
        let mut inspected_legs = 0usize;
        let mut groups: BTreeMap<([u8; 32], u32), Group> = BTreeMap::new();
        if !wanted.is_empty() {
            for (i, row) in fa_journal::op_witness::vertices_at(&book.db, ledger.known_at()).map_err(KernelError::from).map_err(BookError::from)?
                .into_iter().enumerate() {
                if i % 256 == 0 { query.checkpoint().map_err(BookError::Context)?; }
                if !row.labels.contains(&label::ENTRY) { continue; }
                let entry = fa_journal::entry_storage::decode_at(&book.db, &row, ledger.known_at())
                    .map_err(BookError::from)?;
                if !wanted.contains(&entry.entry_digest) { continue; }
                let p = &entry.proposal;
                if !seen.insert(entry.entry_digest) || p.book_id != ledger.book_id()
                    || p.branch_id != Id128::TRUNK || !p.class.is_registered()
                    || p.class.is_control() || p.class == EntryClass::PENDING
                { return Err(invalid("cash policy source entry has a different identity or posting class").into()); }
                for (ordinal, leg) in p.legs.iter().enumerate() {
                    if ordinal % 256 == 0 { query.checkpoint().map_err(BookError::Context)?; }
                    if !wanted_groups.contains(&(entry.entry_digest, leg.amount.unit.0)) || leg.amount.mantissa == 0 { continue; }
                    if inspected_legs == MAX_CASH_FLOW_POLICY_SOURCE_LEGS {
                        return Err(invalid("policy classification exceeds one million relevant source legs; narrow the selected interval").into());
                    }
                    inspected_legs += 1;
                    if leg.amount.mantissa < 0 { return Err(invalid("cash policy source contains a negative leg magnitude").into()); }
                    let group = groups.entry((entry.entry_digest, leg.amount.unit.0)).or_default();
                    let source_leg = SourceLeg {
                        account: leg.account_ref.0, side: leg.side, amount: leg.amount.mantissa,
                    };
                    if !cash.contains(&leg.account_ref.0) {
                        group.counterparts.push(source_leg);
                        continue;
                    }
                    let ordinal = u32::try_from(ordinal).map_err(|_| invalid("cash leg ordinal exceeds its bound"))?;
                    let (line, cell) = expected.remove(&(entry.entry_digest, ordinal))
                        .ok_or_else(|| invalid("complete entry cash leg is absent from the native selection"))?;
                    let (debits, credits) = match leg.side {
                        Side::Debit => (leg.amount.mantissa, 0), Side::Credit => (0, leg.amount.mantissa),
                    };
                    if cell.account_id != leg.account_ref.0 || cell.unit_id != leg.amount.unit.0
                        || line.debits != debits || line.credits != credits
                        || line.effective_day != p.effective_date || line.recorded_seq != row.created_at.0
                    { return Err(invalid("cash policy citation differs from the complete native entry payload").into()); }
                    group.cash.push((ordinal, source_leg));
                }
            }
        }
        if !expected.is_empty() { return Err(invalid("cash policy native source is missing selected entries").into()); }
        let mut decided: Vec<(CashFlowPolicyDecision, i128)> = Vec::new();
        decided.try_reserve(ledger.lines().len()).map_err(|_| invalid("cannot reserve cash policy decisions"))?;
        for ((digest, unit), group) in groups {
            query.checkpoint().map_err(BookError::Context)?;
            let counterparts: BTreeSet<_> = group.counterparts.iter().map(|leg| leg.account).collect();
            let cash_accounts: BTreeSet<_> = group.cash.iter().map(|(_, leg)| leg.account).collect();
            let inherited = automatic(&counterparts, cash_accounts.len(), &rules);
            for &(ordinal, leg) in &group.cash {
                if decided.len().is_multiple_of(256) { query.checkpoint().map_err(BookError::Context)?; }
                let whole = |activity| vec![CashFlowPortion { activity, amount: leg.amount }];
                let (basis, portions) = match (overrides.remove(&(digest, ordinal)), inherited) {
                    (Some(activity), _) => (CashFlowDecisionBasis::ExplicitOverride, whole(activity)),
                    (None, Some((activity, basis))) => (basis, whole(activity)),
                    (None, None) => {
                        let portions = divided(&group.cash, &group.counterparts, &rules).ok_or_else(|| {
                            let code = |id| chart.accounts().get(&VId(id)).map_or_else(|| format!("{id:032x}"), |a| a.code.clone());
                            undecided(&digest, ordinal, unit, &obstacle(&group, &rules, code))
                        })?;
                        (CashFlowDecisionBasis::CounterLegs, portions)
                    }
                };
                for portion in portions {
                    decided.push((CashFlowPolicyDecision {
                        entry_digest: digest, leg_index: ordinal, activity: portion.activity, basis,
                    }, portion.amount));
                }
            }
        }
        if !overrides.is_empty() { return Err(invalid("cash policy override names a leg outside the selected native cash activity").into()); }
        if decided.len() > MAX_GENERAL_LEDGER_LINES { return Err(invalid("cash policy derives too many portions; narrow the selected interval").into()); }
        decided.sort_unstable_by_key(|(d, _)| (d.entry_digest, d.leg_index, d.activity));
        let classification = classification(&policy, &decided);
        let decisions = decided.into_iter().map(|(decision, _)| decision).collect();
        query.checkpoint().map_err(BookError::Context)?;
        Ok(Resolved { policy, classification, decisions })
    });
    query.checkpoint().map_err(BookError::Context)?;
    outcome(result)
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Resolve an explicit reusable policy against complete original entries at
    /// the cash reader's ONE prefix, under CURRENT whole-book Read authority.
    /// Then invoke the existing cash engine; no second amount fold is introduced.
    pub fn cash_flow_with_policy(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        request: &RollForwardRequest,
        policy: &CashFlowPolicy,
    ) -> Outcome<PolicyCashFlow> {
        let ledger = match self.general_ledger(cx, principal, capability, request)? {
            Ok(v) => v,
            Err(r) => return Ok(Err(r)),
        };
        self.project_cash_flow_policy(cx, ledger, policy)
    }

    pub(crate) fn project_cash_flow_policy(
        &self,
        cx: &PurposeContexts,
        ledger: GeneralLedger,
        policy: &CashFlowPolicy,
    ) -> Outcome<PolicyCashFlow> {
        let resolved = match resolve(self, cx, &ledger, policy)? {
            Ok(v) => v,
            Err(r) => return Ok(Err(r)),
        };
        let query = cx.query();
        let report = match &resolved.classification {
            Classification::Whole(definition) => ledger
                .classify_cash_flow(&query, definition)?
                .map(PolicyCashReport::Whole),
            Classification::Divided(definition) => ledger
                .split_cash_flow(&query, definition)?
                .map(PolicyCashReport::Divided),
        };
        let report = match report {
            Ok(v) => v,
            Err(r) => return Ok(Err(r)),
        };
        cx.query().checkpoint().map_err(BookError::Context)?;
        Ok(Ok(PolicyCashFlow {
            policy: resolved.policy,
            report,
            decisions: resolved.decisions,
        }))
    }
}
