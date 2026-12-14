//! Reviewed purchase price allocations for the reporting-currency profile.
//! Only the excess over historical contributed capital belongs in this entry.
//! The ordinary investment/capital elimination still proves the book basis.

use std::collections::{BTreeMap, BTreeSet};

use fa_model::{AccountType, Id128, Oid, Writer, domain_digest};
use fa_time::DateDay;

use super::{MultiBookConsolidationInput, PreparedSources, chart_index, derived_accounts, invalid};
use crate::concordat::{ConcordatError, EliminationEntry, push_reversing_leg};

const ALLOCATION_FORMAT: &[u8] = b"fa:multi-book-acquisition-allocation:v1";
const MAX_COMPONENTS: usize = 1024;

/// One signed change to a group chart leaf, in reporting-unit minor units.
/// Positive means debit and negative means credit for either kind of account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcquisitionComponent {
    pub account_id: u128,
    pub debit_net: i128,
    /// An explicit goodwill debit. No residual leg is inferred by the engine.
    pub goodwill: bool,
}

/// A reviewed allocation for a direct, wholly owned purchase. The caller
/// retains the original approved evidence, including the historical basis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcquisitionAllocation {
    pub parent_entity: Id128,
    pub subsidiary_entity: Id128,
    pub investment_account_id: u128,
    pub acquisition_date: DateDay,
    /// The parent's investment debit in the reporting unit.
    pub consideration: i128,
    /// The subsidiary's contributed capital credit in the reporting unit.
    pub historical_capital: i128,
    pub ownership_bps: u16,
    pub components: Vec<AcquisitionComponent>,
    /// Commitment to this allocation's approved record and source evidence.
    pub evidence_digest: Oid,
}

pub(in crate::concordat) struct PreparedAllocation<'a> {
    record: &'a AcquisitionAllocation,
    components: Vec<&'a AcquisitionComponent>,
}

pub(in crate::concordat) type Acquisitions<'a> = BTreeMap<(Id128, u128), PreparedAllocation<'a>>;

pub(super) fn prepare<'a>(
    input: &MultiBookConsolidationInput,
    sources: &PreparedSources<'_>,
    allocations: &'a [AcquisitionAllocation],
) -> Result<Acquisitions<'a>, ConcordatError> {
    let mut prepared = BTreeMap::new();
    if allocations.is_empty() {
        return Ok(prepared);
    }
    // prepare_sources has already bounded and validated the ownership forest.
    if allocations.len() > input.ownership.len() {
        return Err(invalid("more acquisition allocations than ownership links"));
    }
    let accounts = chart_index(&input.accounts, "acquisition chart")?;
    let reserved = derived_accounts(input, sources);
    let mut evidence = BTreeSet::new();
    let mut roles = BTreeMap::new();
    for record in allocations {
        if record.acquisition_date > input.effective_through
            || record.historical_capital <= 0
            || record.consideration <= record.historical_capital
            || record.ownership_bps != 10_000
        {
            return Err(invalid(
                "acquisition requires full ownership by the reporting date and consideration above positive historical capital",
            ));
        }
        if record.evidence_digest.0 == [0; 32] || !evidence.insert(record.evidence_digest.0) {
            return Err(invalid("acquisition evidence must be nonzero and unique"));
        }
        let key = (record.parent_entity, record.investment_account_id);
        let mut links = input
            .ownership
            .iter()
            .filter(|owner| (owner.parent_entity, owner.investment_account_id) == key);
        if !links.next().is_some_and(|owner| {
            owner.subsidiary_entity == record.subsidiary_entity
                && owner.ownership_bps == record.ownership_bps
        }) || links.next().is_some()
            || input.ownership.iter().any(|owner| {
                owner.parent_entity == record.subsidiary_entity
                    || owner.subsidiary_entity == record.parent_entity
            })
        {
            return Err(invalid(
                "acquisition needs a matching direct wholly owned subsidiary and a dedicated investment account",
            ));
        }
        if record.components.is_empty() || record.components.len() > MAX_COMPONENTS {
            return Err(invalid("acquisition requires 1..=1024 components"));
        }
        let mut components: Vec<_> = record.components.iter().collect();
        components.sort_unstable_by_key(|part| part.account_id);
        let mut previous = None;
        let mut goodwill = false;
        for part in &components {
            let id = part.account_id;
            let Some(account) = accounts.get(&id) else {
                return Err(invalid(format!("unknown acquisition account {id:032x}")));
            };
            let kind = AccountType(account.account_type);
            if !account.is_leaf
                || !matches!(kind, AccountType::ASSET | AccountType::LIABILITY)
                || reserved.contains(&id)
                || previous == Some(id)
                || part.debit_net == 0
            {
                return Err(invalid(format!(
                    "acquisition component {id:032x} needs a nonzero change on a distinct ordinary asset or liability leaf"
                )));
            }
            previous = Some(id);
            if roles
                .insert(id, part.goodwill)
                .is_some_and(|prior| prior != part.goodwill)
            {
                return Err(invalid(
                    "acquisition account has inconsistent goodwill roles",
                ));
            }
            if part.goodwill {
                if goodwill || kind != AccountType::ASSET || part.debit_net < 0 {
                    return Err(invalid(
                        "acquisition goodwill must be a single positive asset debit",
                    ));
                }
                goodwill = true;
            }
        }
        if prepared
            .insert(key, PreparedAllocation { record, components })
            .is_some()
        {
            return Err(invalid("duplicate acquisition for one investment"));
        }
    }
    Ok(prepared)
}

impl PreparedAllocation<'_> {
    pub(in crate::concordat) fn elimination(
        &self,
        unit_id: u32,
        investment_debit: i128,
        capital_credit: i128,
    ) -> Result<EliminationEntry, ConcordatError> {
        let record = self.record;
        if investment_debit != record.consideration || capital_credit != record.historical_capital {
            return Err(invalid(format!(
                "acquisition for {} binds investment {} and historical capital {}, found {investment_debit} and {capital_credit}",
                record.subsidiary_entity.to_hex(),
                record.consideration,
                record.historical_capital,
            )));
        }
        let premium = investment_debit
            .checked_sub(capital_credit)
            .ok_or(ConcordatError::Overflow("acquisition premium"))?;
        let mut legs = Vec::new();
        push_reversing_leg(
            &mut legs,
            record.parent_entity,
            record.investment_account_id,
            unit_id,
            premium,
        )?;
        for part in &self.components {
            let reverse = part
                .debit_net
                .checked_neg()
                .ok_or(ConcordatError::Overflow("acquisition component negation"))?;
            push_reversing_leg(
                &mut legs,
                record.subsidiary_entity,
                part.account_id,
                unit_id,
                reverse,
            )?;
        }
        let subsidiary = record.subsidiary_entity.to_hex();
        let entry = EliminationEntry {
            code: format!("ELIM-PPA-{subsidiary}-U{unit_id}"),
            description: format!("Allocate investment premium for subsidiary {subsidiary}"),
            unit_id,
            legs,
        };
        // The independent wide totals require fair-value changes plus the
        // explicit goodwill debit (if any) to equal exactly the premium.
        if !entry.is_balanced() {
            return Err(invalid(format!(
                "acquisition fair-value changes and goodwill must equal the premium of {premium}"
            )));
        }
        Ok(entry)
    }
}

pub(super) fn bind(original: Oid, acquisitions: &Acquisitions<'_>) -> Result<Oid, ConcordatError> {
    if acquisitions.is_empty() {
        return Ok(original);
    }
    let ordered: Vec<_> = acquisitions.values().collect();
    let mut writer = Writer::new();
    writer
        .fixed(&original.0)
        .list(&ordered, |writer, allocation| {
            let record = allocation.record;
            writer
                .fixed(&record.parent_entity.0)
                .fixed(&record.subsidiary_entity.0)
                .u128(record.investment_account_id)
                .i32(record.acquisition_date.0)
                .i128(record.consideration)
                .i128(record.historical_capital)
                .u16(record.ownership_bps)
                .fixed(&record.evidence_digest.0)
                .list(&allocation.components, |writer, part| {
                    writer
                        .u128(part.account_id)
                        .i128(part.debit_net)
                        .bool(part.goodwill);
                });
        });
    let bytes = writer
        .finish()
        .map_err(|error| invalid(error.to_string()))?;
    Ok(Oid(domain_digest(ALLOCATION_FORMAT, &[&bytes])))
}
