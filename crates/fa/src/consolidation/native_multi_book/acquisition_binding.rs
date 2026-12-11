//! Connect a reviewed purchase allocation to the two original ledgers.
//! Closing balances alone cannot distinguish a purchase from a later capital
//! increase, a reversal, or earnings that arose before control.

use std::collections::BTreeMap;

use asupersync::fs::Vfs;
use fa_journal::genesis::{BookContext, UnitPolicy};
use fa_journal::rea::RelationshipRow;
use fa_journal::{AccountRoles, Refusal};
use fa_model::{Entry, EntryClass, EntryOrigin, Id128, Oid, domain_digest};
use fa_money::{Side, UnitId};
use fa_time::DateDay;
use fgdb::Database;
use fgdb_types::{CommitSeq, VId};

use super::super::multi_book::{
    AcquisitionAllocation, AcquisitionComponent, BookMemberInput, GroupAdjustments,
    MultiBookConsolidationInput,
};
use super::{NativeAcquisition, NativeConsolidationMember, adjustments, refused};
use crate::Outcome;

impl super::NativeMultiBookConsolidation {
    /// Reviewed inputs from the native read. Keep the predecessor check tied
    /// to that read even when callers edit public presentation fields.
    #[must_use]
    pub fn acquisitions(&self) -> &[NativeAcquisition] {
        &self.acquisitions
    }

    /// A successor period carries the original allocation unchanged. A
    /// same-period revision may replace the valuation for the same purchase.
    pub fn validate_acquisition_history(&self, prior: &Self) -> Result<(), Refusal> {
        let revision = prior.group.period == self.group.period;
        let previous: BTreeMap<_, _> = prior
            .acquisitions
            .iter()
            .map(|item| (item.subsidiary_book_id, item))
            .collect();
        let mut carried = 0;
        for item in &self.acquisitions {
            let Some(before) = previous.get(&item.subsidiary_book_id) else {
                if revision || item.acquired_on <= prior.group.effective_through {
                    return Err(refused(
                        "a new acquisition must start after the preceding group's period end",
                    ));
                }
                continue;
            };
            if (!revision && item.document != before.document)
                || item.parent_book_id != before.parent_book_id
                || item.parent != before.parent
                || item.subsidiary != before.subsidiary
                || item.acquired_on != before.acquired_on
                || item.investment_account != before.investment_account
                || item.historical_capital != before.historical_capital
                || item.consideration != before.consideration
            {
                return Err(refused(
                    "acquisition history changed the purchase basis or replaced a prior-period Workpaper without a same-period correction",
                ));
            }
            carried += 1;
        }
        if carried != previous.len() {
            return Err(refused(
                "acquisition history omits a previously allocated investment",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub(super) struct Activity {
    first: DateDay,
    last: DateDay,
    direct_debits: bool,
    direct_credits: bool,
}

pub(super) fn observe(
    activity: &mut BTreeMap<u128, Activity>,
    entry: &Entry,
    through: DateDay,
    unit: UnitId,
) {
    let proposal = &entry.proposal;
    let date = proposal.effective_date;
    if proposal.class == EntryClass::PENDING || date > through {
        return;
    }
    for leg in &proposal.legs {
        if leg.amount.mantissa == 0 {
            continue;
        }
        let direct = matches!(proposal.class, EntryClass::ORIGINAL | EntryClass::ADJUSTING)
            && matches!(proposal.origin, EntryOrigin::Intent { .. })
            && leg.amount.unit == unit
            && leg.base_amount.is_none_or(|base| base == leg.amount)
            && leg.amount.mantissa > 0;
        let facts = activity.entry(leg.account_ref.0).or_insert(Activity {
            first: date,
            last: date,
            direct_debits: true,
            direct_credits: true,
        });
        facts.first = facts.first.min(date);
        facts.last = facts.last.max(date);
        facts.direct_debits &= direct && leg.side == Side::Debit;
        facts.direct_credits &= direct && leg.side == Side::Credit;
    }
}

fn validate_history(
    member: &BookMemberInput,
    selected: &NativeConsolidationMember,
    group_types: &BTreeMap<u128, u8>,
    roles: &AccountRoles,
    date: DateDay,
    investment: Option<u128>,
) -> Result<(), Refusal> {
    let mut found = false;
    for mapping in &member.mapping.entries {
        let Some(facts) = selected.source.activity.get(&mapping.source_account_id) else {
            continue;
        };
        let target = mapping.group_account_id;
        if let Some(investment) = investment {
            if target == investment {
                if !facts.direct_debits || facts.first != date || facts.last != date {
                    return Err(refused(
                        "the parent's dedicated investment must contain only direct purchase debits on the control date",
                    ));
                }
                found = true;
            }
        } else if roles.holds(VId(target), "contributed_capital") {
            if !facts.direct_credits || facts.last > date {
                return Err(refused(
                    "historical capital requires direct credits through acquisition and no subsequent capital changes",
                ));
            }
            found = true;
        } else if facts.first <= date && matches!(group_types.get(&target), Some(3..=5)) {
            return Err(refused(
                "subsidiary equity other than contributed capital or income activity on or before acquisition requires a separate pre-control earnings basis",
            ));
        }
    }
    if !found {
        return Err(refused(
            "acquisition lacks original member investment or contributed capital postings",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn bind<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
    input: &MultiBookConsolidationInput,
    selected: &[NativeConsolidationMember],
    acquisitions: &[NativeAcquisition],
    roles: &AccountRoles,
    controls: &BTreeMap<(Id128, Id128), &RelationshipRow>,
    adjustments: Option<&GroupAdjustments>,
) -> Outcome<Vec<AcquisitionAllocation>> {
    let mut allocations = Vec::with_capacity(acquisitions.len());
    if acquisitions.is_empty() {
        return Ok(Ok(allocations));
    }
    let chart = fa_journal::chart::read_at(db, book, at)?;
    let accounts: BTreeMap<_, _> = chart
        .accounts()
        .values()
        .map(|row| (row.code.as_str(), row))
        .collect();
    let types = input
        .accounts
        .iter()
        .map(|row| (row.id, row.account_type))
        .collect();
    let unit = UnitId(input.reporting_unit);
    let members: BTreeMap<_, _> = selected
        .iter()
        .zip(&input.members)
        .map(|(source, mapped)| (source.entity_code.as_str(), (source, mapped)))
        .collect();
    for item in acquisitions {
        let (Some(&(parent, parent_input)), Some(&(child, child_input))) = (
            members.get(item.parent.as_str()),
            members.get(item.subsidiary.as_str()),
        ) else {
            return Ok(Err(refused("acquisition names an absent group member")));
        };
        if parent.source.book_id() != item.parent_book_id
            || child.source.book_id() != item.subsidiary_book_id
        {
            return Ok(Err(refused(
                "acquisition does not identify the selected parent and subsidiary books",
            )));
        }
        let pair = (parent_input.entity_id, child_input.entity_id);
        let Some(control) = controls.get(&pair) else {
            return Ok(Err(refused("acquisition has no active OWNS relationship")));
        };
        if control.spec.valid_from != item.acquired_on || item.acquired_on > input.effective_through
        {
            return Ok(Err(refused(
                "acquisition must match the start of the active OWNS relationship",
            )));
        }
        if adjustments.is_some_and(|group| {
            group.members.iter().any(|member| {
                member.entity_id == pair.1
                    && (!member.stock.is_empty() || !member.income.is_empty())
            })
        }) {
            return Ok(Err(refused(
                "an acquired subsidiary with group top-side activity requires a separate acquisition-date adjustment basis",
            )));
        }
        let Some(investment) = accounts.get(item.investment_account.as_str()) else {
            return Ok(Err(refused(
                "acquisition names an unknown investment account",
            )));
        };
        if !roles.holds(investment.vid, "investment_in_subsidiary")
            || investment.normal_balance != 0
            || matches!(investment.unit_policy, UnitPolicy::Single(u) if u != unit)
            || item.consideration.unit != unit
            || item.historical_capital.unit != unit
        {
            return Ok(Err(refused(
                "acquisition requires a reporting-currency investment account, consideration and historical capital",
            )));
        }
        for (source, member, investment) in [
            (parent, parent_input, Some(investment.vid.0)),
            (child, child_input, None),
        ] {
            if let Err(error) =
                validate_history(member, source, &types, roles, item.acquired_on, investment)
            {
                return Ok(Err(error));
            }
        }
        let mut components = Vec::with_capacity(item.components.len());
        for part in &item.components {
            let Some(account) = accounts.get(part.account.as_str()) else {
                return Ok(Err(refused(
                    "acquisition component names an unknown group account",
                )));
            };
            let credit = part.kind == "liability";
            if !account.is_leaf
                || account.account_type != if credit { 2 } else { 1 }
                || account.normal_balance != u8::from(credit)
                || part.amount.unit != unit
                || matches!(account.unit_policy, UnitPolicy::Single(u) if u != unit)
                || adjustments::RESERVED_ROLES
                    .iter()
                    .any(|role| roles.holds(account.vid, role))
            {
                return Ok(Err(refused(
                    "acquisition component requires an unreserved reporting-currency leaf with the declared asset or liability type and normal balance",
                )));
            }
            let debit_net = if credit {
                let Some(net) = part.amount.mantissa.checked_neg() else {
                    return Ok(Err(refused("acquisition liability amount overflow")));
                };
                net
            } else {
                part.amount.mantissa
            };
            components.push(AcquisitionComponent {
                account_id: account.vid.0,
                debit_net,
                goodwill: part.kind == "goodwill",
            });
        }
        let evidence_digest = Oid(domain_digest(
            b"fa:native-acquisition-evidence:v1",
            &[
                &item.document.0,
                &item.evidence.0,
                &item.reviewer.0.to_le_bytes(),
                &item.uploaded_at.0.to_le_bytes(),
                &item.reviewed_at.0.to_le_bytes(),
                &control.control_entry.0.to_le_bytes(),
                &control.recorded_at.0.to_le_bytes(),
                &parent.source.posted_history_digest.0,
                &child.source.posted_history_digest.0,
            ],
        ));
        allocations.push(AcquisitionAllocation {
            parent_entity: pair.0,
            subsidiary_entity: pair.1,
            investment_account_id: investment.vid.0,
            ownership_bps: 10_000,
            acquisition_date: item.acquired_on,
            consideration: item.consideration.mantissa,
            historical_capital: item.historical_capital.mantissa,
            components,
            evidence_digest,
        });
    }
    Ok(Ok(allocations))
}
