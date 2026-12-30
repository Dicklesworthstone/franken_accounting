//! Account, unit-policy, dimension, subledger, and bank-reconciliation
//! cutoff admission helpers for [`super::post`].

use std::collections::{BTreeMap, BTreeSet};

use fa_model::EntryClass;
use fa_model::symbols::{label, property, relation};
use fgdb::{Database, VertexRow, WriteBatch, WriteTxn};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, VId};

use super::Capability;
use crate::genesis::{BookContext, UnitPolicy};
use crate::policy;
use crate::refusal::{KernelError, Outcome, Refusal, Why, code, exit};
use crate::rows::{AccountRow, edge_id, prop};

/// [`BookContext::shown`], as the posting checks call it.
pub(super) fn shown(book: &BookContext, unit: fa_money::UnitId, mantissa: i128) -> String {
    book.shown(unit, mantissa)
}

/// The open posting leaves below a summary account, nearest by name first,
/// for a NOT_A_LEAF refusal's fix (plan §15.3 "errors that teach"). Read from
/// `CHILD_OF` edges at the head: a suggestion only, since the post that uses
/// one is admitted on its own. Nearest means most name words shared with the
/// summary, then code order; at most [`LEAF_SUGGESTIONS`] are named.
fn leaf_suggestions<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    summary: &AccountRow,
    on: fa_time::DateDay,
) -> Result<Vec<String>, KernelError> {
    let words = |name: &str| -> BTreeSet<String> {
        name.split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect()
    };
    let near = words(&summary.name);
    let mut seen = BTreeSet::new();
    let mut pending = vec![summary.vid];
    let mut leaves: Vec<(usize, String)> = Vec::new();
    while let Some(vid) = pending.pop() {
        if !seen.insert(vid) {
            continue;
        }
        let Some(row) = db.vertex(vid)? else {
            continue;
        };
        if !row.labels.contains(&label::ACCOUNT) || row.retired_at.is_some() {
            continue;
        }
        let account = AccountRow::decode(&row)?;
        if !account.is_leaf {
            pending.extend(db.in_neighbours(vid, relation::CHILD_OF)?);
            continue;
        }
        if crate::chart::AccountEffectivity::decode_from_row(&row)?.is_effective_at(on) {
            let shared = words(&account.name).intersection(&near).count();
            leaves.push((shared, account.code));
        }
    }
    leaves.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    Ok(leaves
        .into_iter()
        .take(LEAF_SUGGESTIONS)
        .map(|(_, code)| code)
        .collect())
}

/// How many leaves a NOT_A_LEAF refusal names.
const LEAF_SUGGESTIONS: usize = 20;

/// Whether an account's unit policy admits `unit` (plan §4.3, §4.4).
///
/// An unlimited `Single(u)` account admits `u` and any precision version of
/// the same unit code and kind (for example, `USD@v0` and `USD@v1`); cutover
/// admissibility on `effective_date` is enforced separately by
/// [`crate::unit_evolution::check_unit_cutover_with`].
///
/// A **balance-limited** `Single(u)` account (`account.limit.is_some()`)
/// admits ONLY the exact unit version `u` because its bounds and `LimitCell`
/// are denominated in `u`'s mantissas and must never silently mix scales.
#[must_use]
pub fn admits_unit(book: &BookContext, account: &AccountRow, unit: fa_money::UnitId) -> bool {
    match account.unit_policy {
        UnitPolicy::Single(u) => {
            if u == unit {
                true
            } else if account.limit.is_some() {
                false
            } else {
                book.units.same_family(u, unit)
            }
        }
        UnitPolicy::AnyCurrency => book
            .units
            .get(unit)
            .is_some_and(|u| matches!(u.kind, fa_money::UnitKind::Currency { .. })),
        UnitPolicy::AnyUnit => true,
    }
}

/// The open leaves whose unit policy admits `unit`, for a UNIT_POLICY
/// refusal: the refused account's type first, then most name words shared
/// with it, then code order; at most [`LEAF_SUGGESTIONS`]. Read from the
/// chart at the head (a suggestion; the post that uses one is admitted on
/// its own).
fn unit_account_suggestions<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    refused: &AccountRow,
    unit: fa_money::UnitId,
    on: fa_time::DateDay,
) -> Result<Vec<String>, KernelError> {
    let words = |name: &str| -> BTreeSet<String> {
        name.split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect()
    };
    let near = words(&refused.name);
    let mut found: Vec<(bool, usize, String)> = Vec::new();
    for vid in db.in_neighbours(crate::rows::book_root(), relation::IN_BOOK)? {
        let Some(row) = db.vertex(vid)? else {
            continue;
        };
        if !row.labels.contains(&label::ACCOUNT) || row.retired_at.is_some() {
            continue;
        }
        let account = AccountRow::decode(&row)?;
        if !account.is_leaf
            || !admits_unit(book, &account, unit)
            || !crate::chart::AccountEffectivity::decode_from_row(&row)?.is_effective_at(on)
        {
            continue;
        }
        let same_type = account.account_type == refused.account_type;
        let shared = words(&account.name).intersection(&near).count();
        found.push((same_type, shared, account.code));
    }
    found.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then(b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    Ok(found
        .into_iter()
        .take(LEAF_SUGGESTIONS)
        .map(|(_, _, code)| code)
        .collect())
}

/// A reconciled account's cutoff protects every later leg at or before that
/// date. The account endpoint is a real native absence witness: publishing a
/// new attestation's mandatory ATTESTS edge conflicts with a prepared posting.
/// The immutable claim remains protected even after its live balance drifts.
#[allow(clippy::too_many_arguments)]
pub(crate) fn reconciliation_citations<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    effective_date: fa_time::DateDay,
    legs: &[fa_model::LegPayload],
    history: &mut Option<crate::bank::ReconciliationHistory>,
) -> Outcome<Vec<crate::bank::BankDecisionRef>> {
    let accounts = legs
        .iter()
        .map(|leg| ((leg.account_ref, leg.amount.unit), effective_date))
        .collect();
    reconciliation_citations_for_accounts(txn, db, ctx, book, capability, &accounts, history)
}

/// A migration activation can touch several dates. The earliest new effective
/// day on each account and currency is sufficient to judge every cutoff once.
pub(crate) fn reconciliation_citations_for_accounts<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    account_dates: &BTreeMap<(VId, fa_money::UnitId), fa_time::DateDay>,
    history: &mut Option<crate::bank::ReconciliationHistory>,
) -> Outcome<Vec<crate::bank::BankDecisionRef>> {
    if account_dates.is_empty() {
        return Ok(Ok(Vec::new()));
    }
    let accounts: Vec<_> = account_dates
        .keys()
        .map(|(account, _)| *account)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let locks =
        match crate::bank::witness_reconciliation_locks(db, ctx, book, txn, &accounts, history)? {
            Ok(locks) => locks,
            Err(refusal) => return Ok(Err(refusal)),
        };
    let mut citations = BTreeSet::new();
    for lock in locks {
        let Some(effective_date) = account_dates.get(&(lock.account, lock.unit)) else {
            // Multi-currency leaves may have independent statement closes;
            // another currency does not contribute to this exact cash fold.
            continue;
        };
        if *effective_date > lock.reconciled_through {
            continue;
        }
        if let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Reconcile,
            "posting into an attested bank reconciliation",
        ) {
            let row = txn.vertex(db, lock.account)?.ok_or_else(|| {
                KernelError::Corrupt("a reconciled account has no account row".into())
            })?;
            let account = AccountRow::decode(&row)?;
            let mut refusal = policy::refusal(&denial)
                .at("account", account.locus())
                .at("unit", book.unit_code(lock.unit))
                .at("attestation", format!("{:032x}", lock.attestation.vid.0));
            refusal.message = format!(
                "{}; {} in {} is reconciled through {}, and this entry is effective {}",
                refusal.message,
                account.shown(),
                book.unit_code(lock.unit),
                lock.reconciled_through.render(),
                effective_date.render(),
            );
            refusal.cite = "plan §9.4 (postings on or before an attested cash cutoff require reconcile; historical assertions remain immutable)".into();
            refusal.fix = "have an authorized reconciler review and post the backdated change; the new entry will retain a citation to the affected attestation and bank status will report its live drift".into();
            return Ok(Err(refusal));
        }
        citations.insert(lock.attestation);
    }
    Ok(Ok(citations.into_iter().collect()))
}

/// Retain every affected assertion in the same publication as its authorized
/// late change. These edges are evidence for the live reconciliation monitor,
/// not a mutable replacement for the assertion or a separately stored balance.
pub(crate) fn reconciliation_edges(
    entry: VId,
    citations: &[crate::bank::BankDecisionRef],
) -> Option<WriteBatch> {
    if citations.is_empty() {
        return None;
    }
    let mut batch = WriteBatch::new(relation::CITES);
    for citation in citations {
        batch.add_edge(
            edge_id(relation::CITES, entry, citation.vid),
            entry,
            citation.vid,
            vec![],
        );
    }
    Some(batch)
}

/// Ordinary and automatic postings share every account, unit and native
/// subledger law. Callers supply transaction point reads for publication;
/// retained Open retries supply the exact pre-transition prefix instead.
pub(crate) fn admit_accounts<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    class: EntryClass,
    effective_date: fa_time::DateDay,
    legs: &[fa_model::LegPayload],
    mut read_vertex: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Outcome<Vec<AccountRow>> {
    let mut accounts: Vec<AccountRow> = Vec::with_capacity(legs.len());
    // Admission stages nothing, so a vertex read again for a later leg is the
    // same row. A transaction's point read walks every effect it has staged,
    // so without this each leg of a large batch would pay for the whole batch.
    let mut seen: BTreeMap<VId, Option<VertexRow>> = BTreeMap::new();
    let mut read_vertex = |vid: VId| -> Result<Option<VertexRow>, KernelError> {
        if let Some(row) = seen.get(&vid) {
            return Ok(row.clone());
        }
        let row = read_vertex(vid)?;
        seen.insert(vid, row.clone());
        Ok(row)
    };
    // Each registered dimension's requiring accounts, by one point read of
    // its Dimension vertex per entry (fa-ficc); none bind legs the law
    // dictates.
    let chooses = crate::dimension::preparer_chooses_legs(class);
    let required = if chooses {
        crate::dimension::required_dimensions(book, &mut read_vertex)?
    } else {
        std::collections::BTreeMap::new()
    };
    // The cutover law reads only the unit and the entry's date, so the first
    // leg in a unit settles it for every other leg in that unit.
    let mut checked_units = BTreeSet::new();
    for (i, leg) in legs.iter().enumerate() {
        let Some(row) = read_vertex(leg.account_ref)? else {
            return Ok(Err(Refusal::new(
                code::UNKNOWN_ACCOUNT,
                exit::REFUSAL,
                format!("leg {i} names an account, which this book does not have"),
                "plan §4.3",
                "fa chart list --json to find the account, or fa chart import to add it",
            )
            .at("leg", i)
            .at_missing("account", leg.account_ref, "an account")));
        };
        // A caller-supplied vid that names some other vertex (an entry, a
        // period, a document) is the same lawful mistake as a missing one,
        // never a corrupt Account row (fa-l93 D9).
        if !row.labels.contains(&label::ACCOUNT) {
            return Ok(Err(Refusal::new(
                code::UNKNOWN_ACCOUNT,
                exit::REFUSAL,
                format!("leg {i} names a vertex that is not an account of this book"),
                "plan §4.3",
                "fa chart list --json to find the account, or fa chart import to add it",
            )
            .at("leg", i)));
        }
        let account = AccountRow::decode(&row)?;
        let effectivity = crate::chart::AccountEffectivity::decode_from_row(&row)?;
        // An account that became a summary keeps the entries it has. Only the
        // legs they dictate still reach it: an exact Reversal, the Resolution
        // of a hold, and the year-end Closing of its own income or expense.
        let dictated = effectivity.promoted_on.is_some()
            && match class {
                EntryClass::REVERSAL | EntryClass::RESOLUTION => true,
                EntryClass::CLOSING => fa_model::AccountType(account.account_type).is_flow(),
                _ => false,
            };
        if !account.is_leaf && !dictated {
            let leaves = leaf_suggestions(db, &account, effective_date)?;
            let fix = match leaves.first() {
                Some(nearest) => format!(
                    "post to a leaf under `{}`: `{nearest}` is the nearest by name (fa chart list --json lists them all)",
                    account.code
                ),
                None => format!(
                    "post to a leaf under `{}`; none is open on {} (fa chart list --json)",
                    account.code, effective_date
                ),
            };
            let fix = if effectivity.promoted_on.is_some() {
                format!(
                    "{fix}; an amount `{}` already has moves only with its entry: fa replace <vid>",
                    account.code
                )
            } else {
                fix
            };
            return Ok(Err(Refusal::new(
                code::NOT_A_LEAF,
                exit::REFUSAL,
                format!("leg {i} posts to `{}`, a summary account", account.code),
                "plan §4.3 (only leaves accept legs)",
                fix,
            )
            .at("leg", i)
            .at("account", account.code.clone())
            .because(Why::Law("FA-INV-01.leaf-only".to_string()))
            .or_field_change(format!("legs[{i}].account"), leaves)));
        }
        // Past its end an account takes one more leg: the year-end Closing of
        // its own income or expense.
        let open = if class == EntryClass::CLOSING {
            effectivity.closes_at(fa_model::AccountType(account.account_type), effective_date)
        } else {
            effectivity.is_effective_at(effective_date)
        };
        if !open {
            return Ok(Err(Refusal::new(
                code::NOT_A_LEAF,
                exit::REFUSAL,
                format!(
                    "leg {i} posts to `{}` on {}, outside its effective interval [opened: {:?}, closed: {:?})",
                    account.code, effective_date, effectivity.opened, effectivity.closed
                ),
                "FA-INV-01.account-effective (plan §4.3, §5.6: every leg's account is open at the entry's effective date)",
                format!(
                    "choose an effective date within `{}`'s open interval or post to an open leaf account",
                    account.code
                ),
            )));
        }
        if book.units.get(leg.amount.unit).is_none() {
            return Ok(Err(Refusal::new(
                code::UNIT_UNREGISTERED,
                exit::REFUSAL,
                format!(
                    "leg {i}: unit id {} is not registered in this book",
                    leg.amount.unit.0
                ),
                "plan §4.4 (amounts are mantissas at a registered unit version's scale)",
                "post in a unit registered in registries/units.toml (fa book info --json reports units_registered)",
            )
            .at("leg", i)));
        }
        // Dictated-leg classes (exact side-swap Reversal, Pending-hold
        // Resolution, and year-end Closing) must match their historical
        // source entry's exact UnitId, so a version a newer one replaced
        // stays open to them (plan §4.4). One that has not begun does not:
        // dated earlier, the entry would put the finer unit into balances
        // from before it existed.
        if checked_units.insert(leg.amount.unit) {
            let refusal = if matches!(
                class,
                EntryClass::REVERSAL | EntryClass::RESOLUTION | EntryClass::CLOSING
            ) {
                crate::unit_evolution::check_unit_begun_with(
                    book,
                    leg.amount.unit,
                    i,
                    effective_date,
                    true,
                    &mut read_vertex,
                )?
            } else {
                crate::unit_evolution::check_unit_cutover_with(
                    book,
                    leg.amount.unit,
                    i,
                    effective_date,
                    &mut read_vertex,
                )?
            };
            if let Some(refusal) = refusal {
                return Ok(Err(refusal));
            }
        }
        if !admits_unit(book, &account, leg.amount.unit) {
            let unit_spelling = |u: fa_money::UnitId| {
                book.units.get(u).map_or_else(
                    || u.0.to_string(),
                    |unit| {
                        if unit.version == 0 && book.units.lookup(&unit.code) != Some(u) {
                            format!("{}@v0", unit.code)
                        } else {
                            unit.spelling()
                        }
                    },
                )
            };
            let admits = match account.unit_policy {
                UnitPolicy::Single(u) => unit_spelling(u),
                UnitPolicy::AnyCurrency => "any currency".to_string(),
                UnitPolicy::AnyUnit => "any unit".to_string(),
            };
            let leg_spelling = unit_spelling(leg.amount.unit);
            let is_limited_scale_mismatch = account.limit.is_some()
                && matches!(account.unit_policy, UnitPolicy::Single(u) if u != leg.amount.unit && book.units.same_family(u, leg.amount.unit));
            // Changing one leg's unit would unbalance the entry; the
            // field that fixes it is the leg's account.
            let accounts =
                unit_account_suggestions(db, book, &account, leg.amount.unit, effective_date)?;
            let message = if is_limited_scale_mismatch {
                format!(
                    "leg {i}: balance-limited account `{}` enforces bounds in `{admits}` and cannot mix scales with `{leg_spelling}`",
                    account.code
                )
            } else {
                format!(
                    "leg {i}: account `{}` does not accept unit {leg_spelling}",
                    account.code
                )
            };
            let fix = if is_limited_scale_mismatch {
                format!(
                    "open a separate balance-limited leaf account denominated in `{leg_spelling}` (with bounds at `{leg_spelling}`'s scale), or post to an account whose policy admits `{leg_spelling}`"
                )
            } else {
                format!(
                    "post in the account's unit ({admits}) or choose an account whose policy admits {leg_spelling}"
                )
            };
            return Ok(Err(Refusal::new(
                code::UNIT_POLICY,
                exit::REFUSAL,
                message,
                "plan §4.3 unit_policy",
                fix,
            )
            .at("leg", i)
            .at("account", account.code.clone())
            .at("unit", leg_spelling)
            .because(Why::Law("FA-INV-01.unit-policy".to_string()))
            .or_field_change(format!("legs[{i}].account"), accounts)));
        }
        if let Some(refusal) =
            crate::subledger::validate_leg_with(&mut read_vertex, book, &row, leg, i)?
        {
            return Ok(Err(refusal));
        }
        for (dim_id, dim_val_vid) in &leg.dimension_set {
            if *dim_id == fa_model::PARTY_DIMENSION {
                let valid_party_dim = read_vertex(*dim_val_vid)?.is_some_and(|drow| {
                    drow.labels.contains(&label::DIMENSION_VALUE)
                        && prop(&drow, property::DIMENSION_ID)
                            == Some(&CanonicalScalar::Int(i64::from(fa_model::PARTY_DIMENSION)))
                });
                if !valid_party_dim {
                    return Ok(Err(Refusal::new(
                        code::STRUCTURE,
                        exit::USAGE,
                        format!("leg {i} names a party, which does not exist in this book"),
                        "plan §4.1, §4.5 (Party dimension values are bound to created Party vertices)",
                        "fa party list --json lists the parties; fa party add <party.json> creates one (a library caller's id for a code is party_value_vid(book_id, code))",
                    )
                    .at("leg", i)
                    .at_missing("party", *dim_val_vid, "a party")));
                }
            }
        }
        // An applying leg carries its open item's values as dictated
        // (they must match the target's), so like a dictated class it is not
        // judged against windows or requirements; each value must exist.
        let chosen = chooses && leg.settles.is_empty();
        if let Some(refusal) = crate::dimension::admit_leg_dimensions(
            leg,
            i,
            effective_date,
            chosen,
            &mut read_vertex,
        )? {
            return Ok(Err(refusal));
        }
        if chosen
            && let Some(refusal) = crate::dimension::admit_required_dimensions(
                leg,
                i,
                &account.code,
                effective_date,
                &required,
            )
        {
            return Ok(Err(refusal));
        }
        if chosen
            && let Some(refusal) = crate::dimension::admit_dimension_constraints(
                book,
                leg,
                i,
                &account.code,
                &mut read_vertex,
            )?
        {
            return Ok(Err(refusal));
        }
        accounts.push(account);
    }
    Ok(Ok(accounts))
}
