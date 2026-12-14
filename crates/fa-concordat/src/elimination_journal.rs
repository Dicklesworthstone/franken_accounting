//! Cumulative stock eliminations and their incremental journal (plan §12.3).
//!
//! A run's stock already contains the effects of unclosed income. The separate
//! income-statement eliminations describe that period's presentation and must
//! never be appended to this journal a second time.

use std::collections::{BTreeMap, BTreeSet};

use fa_model::Id128;
use fa_model::limits::{MAX_IDEMPOTENCY_KEY_BYTES, MAX_LEGS_PER_ENTRY, MAX_PERIOD_REF_BYTES};

use super::multi_book::{BookSnapshot, MemberBinding, MultiBookConsolidationRun};
use super::{
    ConcordatError, ConsolidationRun, EliminationEntry, MAX_ENTITIES, MAX_IC_PAIRS, checked_net,
};
use crate::intercompany::push_reversing_leg;

// Ordinary, opening and split-stock pairs, plus capital, reserves and
// unclosed earnings for each ownership link. A multi-book run has one unit.
const MAX_ENTRIES: usize = 3 * MAX_IC_PAIRS + 3 * MAX_ENTITIES;
const MAX_CODE_BYTES: usize =
    "ELIM-IC-DECLARED-".len() + MAX_IDEMPOTENCY_KEY_BYTES + "-U4294967295".len();

fn invalid(message: &str) -> ConcordatError {
    ConcordatError::Input(format!("multi-book elimination journal: {message}"))
}

fn valid_period(period: &str) -> bool {
    period.len() <= MAX_PERIOD_REF_BYTES && !period.trim().is_empty()
}

struct Basis<'a> {
    members: BTreeMap<Id128, &'a BookSnapshot>,
    unit: u32,
    accounts: BTreeMap<u128, u8>,
    entries: BTreeMap<&'a str, &'a EliminationEntry>,
}

fn basis<'a>(
    (bindings, run): (&'a [MemberBinding], &'a ConsolidationRun),
) -> Result<Basis<'a>, ConcordatError> {
    let [equity] = run.equity_reconciliations.as_slice() else {
        return Err(invalid("expected one reporting unit"));
    };
    if run.consolidation_book_id == Id128::TRUNK
        || run.known_at == 0
        || !valid_period(&run.period)
        || bindings.is_empty()
        || bindings.len() > MAX_ENTITIES
        || run.eliminations.len() > MAX_ENTRIES
        || run.balance_sheet.mappings.len() > crate::MAX_ACCOUNTS
    {
        return Err(invalid("missing or out-of-bounds group source"));
    }
    let first = &bindings[0].snapshot;
    for (statement, start) in [
        (&run.balance_sheet, None),
        (&run.income_statement, Some(first.effective_from)),
    ] {
        let [column] = statement.columns.as_slice() else {
            return Err(invalid("expected one group statement column"));
        };
        if statement.book_id != run.consolidation_book_id
            || statement.branch_id != run.branch_id
            || statement.known_at != run.known_at
            || column.periods.as_slice() != std::slice::from_ref(&run.period)
            || column.effective_from != start
            || column.effective_through != first.effective_through
        {
            return Err(invalid("group and statement coordinates disagree"));
        }
    }
    let mut books = BTreeSet::from([run.consolidation_book_id]);
    let mut members = BTreeMap::new();
    for member in bindings {
        let snapshot = &member.snapshot;
        if snapshot.book_id == Id128::TRUNK
            || member.entity_id == Id128::TRUNK
            || snapshot.known_at == 0
            || snapshot.source_digest.0 == [0; 32]
            || member.mapping.version == 0
            || !valid_period(&snapshot.period)
            || snapshot.effective_from > snapshot.effective_through
            || snapshot.effective_from != first.effective_from
            || snapshot.effective_through != first.effective_through
            || !books.insert(snapshot.book_id)
            || members.insert(member.entity_id, snapshot).is_some()
        {
            return Err(invalid("invalid, duplicate or misaligned member source"));
        }
    }
    let mut accounts = BTreeMap::new();
    for mapping in &run.balance_sheet.mappings {
        let account = &mapping.account;
        if !account.is_leaf || accounts.insert(account.id, account.account_type).is_some() {
            return Err(invalid("expected distinct group leaf accounts"));
        }
    }
    let mut entries = BTreeMap::new();
    let mut remaining = crate::MAX_BALANCES;
    for entry in &run.eliminations {
        remaining = remaining
            .checked_sub(entry.legs.len())
            .ok_or_else(|| invalid("stock legs exceed the population bound"))?;
        if entry.unit_id != equity.unit_id
            || entry.code.len() > MAX_CODE_BYTES
            || !entry.code.starts_with("ELIM-")
            || entries.insert(entry.code.as_str(), entry).is_some()
            || entry.legs.len() < 2
            || !entry.is_balanced()
        {
            return Err(invalid(
                "expected uniquely coded, balanced stock eliminations in the reporting unit",
            ));
        }
        let mut cells = BTreeSet::new();
        for leg in &entry.legs {
            if (leg.debits == 0) == (leg.credits == 0)
                || !members.contains_key(&leg.entity_id)
                || !accounts.contains_key(&leg.account_id)
                || !cells.insert((leg.entity_id, leg.account_id))
            {
                return Err(invalid(
                    "expected distinct one-sided legs on member entities and group leaves",
                ));
            }
        }
    }
    Ok(Basis {
        members,
        unit: equity.unit_id,
        accounts,
        entries,
    })
}

fn continuity(
    previous: &ConsolidationRun,
    old: &Basis<'_>,
    current: &ConsolidationRun,
    new: &Basis<'_>,
) -> Result<(), ConcordatError> {
    if previous.consolidation_book_id != current.consolidation_book_id
        || previous.branch_id != current.branch_id
        || previous.known_at > current.known_at
        || old.unit != new.unit
        || old.members.len() != new.members.len()
    {
        return Err(invalid(
            "group, branch, reporting unit or member count changed, or the group prefix regressed",
        ));
    }
    let revision = previous.period == current.period;
    for (entity, before) in &old.members {
        let Some(after) = new.members.get(entity) else {
            return Err(invalid("member entity changed"));
        };
        if before.book_id != after.book_id
            || before.branch_id != after.branch_id
            || before.known_at > after.known_at
        {
            return Err(invalid(
                "member book or branch changed, or a member prefix regressed",
            ));
        }
        let aligned = if revision {
            before.period == after.period
                && before.effective_from == after.effective_from
                && before.effective_through == after.effective_through
        } else {
            before.effective_through.0.checked_add(1) == Some(after.effective_from.0)
        };
        if !aligned {
            return Err(invalid(
                "expected a revision of the same period or its contiguous successor",
            ));
        }
    }
    Ok(())
}

/// Derive the balanced stock changes from an empty starting position or a
/// previously consolidated run. Each entry retains its derivation code.
/// Disappearing positions reverse, unchanged ones produce no legs. Sorting by
/// code and then by entity and account makes the output independent of order.
///
/// Callers must rederive both runs from authenticated sources before using
/// these amounts. Structural validation here grants no posting authority.
pub fn elimination_journal(
    previous: Option<&MultiBookConsolidationRun>,
    current: &MultiBookConsolidationRun,
) -> Result<Vec<EliminationEntry>, ConcordatError> {
    elimination_journal_from_runs(
        previous.map(|source| (source.members.as_slice(), &source.run)),
        (&current.members, &current.run),
    )
}

/// Borrow the member vector and report separately when the source adapter
/// retains them in different objects. The same source checks and rules as
/// [`elimination_journal`] apply.
pub fn elimination_journal_from_runs(
    previous: Option<(&[MemberBinding], &ConsolidationRun)>,
    current: (&[MemberBinding], &ConsolidationRun),
) -> Result<Vec<EliminationEntry>, ConcordatError> {
    let new = basis(current)?;
    let old = previous.map(basis).transpose()?;
    if let (Some(previous), Some(old)) = (previous, &old) {
        continuity(previous.1, old, current.1, &new)?;
    }
    let mut codes: BTreeSet<_> = new.entries.keys().copied().collect();
    if let Some(old) = &old {
        codes.extend(old.entries.keys().copied());
    }
    let mut entries = Vec::new();
    for code in codes {
        let mut nets = BTreeMap::<(Id128, u128), [i128; 2]>::new();
        for (index, source) in [old.as_ref(), Some(&new)].into_iter().enumerate() {
            let Some(source) = source else { continue };
            let Some(entry) = source.entries.get(code) else {
                continue;
            };
            for leg in &entry.legs {
                if source.accounts.get(&leg.account_id) != new.accounts.get(&leg.account_id) {
                    return Err(invalid(
                        "a carried account is absent or changed kind in the current group chart",
                    ));
                }
                nets.entry((leg.entity_id, leg.account_id)).or_default()[index] =
                    checked_net(leg.debits, leg.credits)?;
            }
        }
        let mut legs = Vec::new();
        for ((entity, account), [before, after]) in nets {
            // Reverse the excess of prior over current. The helper drops zero
            // movements and checks the magnitude of the debit side.
            let excess = before
                .checked_sub(after)
                .ok_or(ConcordatError::Overflow("cumulative elimination change"))?;
            push_reversing_leg(&mut legs, entity, account, new.unit, excess)?;
        }
        if legs.is_empty() {
            continue;
        }
        if legs.len() > MAX_LEGS_PER_ENTRY {
            return Err(invalid(
                "elimination movement exceeds the per-entry leg limit",
            ));
        }
        let entry = EliminationEntry {
            code: code.to_string(),
            description: format!(
                "Change in cumulative stock elimination {code} for {}",
                current.1.period
            ),
            unit_id: new.unit,
            legs,
        };
        if !entry.is_balanced() {
            return Err(invalid("unbalanced cumulative elimination change"));
        }
        entries.push(entry);
    }
    Ok(entries)
}
