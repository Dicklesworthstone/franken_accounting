//! Retained, independently approved top-side entries in the reporting book.
//!
//! These are ordinary native adjustments, not caller-supplied balances or
//! derived eliminations. They enter each entity after FX translation and before
//! ownership attribution. Native posting remains responsible for period law,
//! evidence and approval authority; this read verifies the retained approval
//! binding and requires an independent Human approval even in an Open period.

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_journal::genesis::BookContext;
use fa_journal::rows::{PeriodRow, book_root, bytes, prop};
use fa_journal::{AccountRoles, KernelError, Refusal};
use fa_model::symbols::{label, property};
use fa_model::{Entry, EntryClass, EntryOrigin, Id128, Oid, Writer, domain_digest};
use fa_money::UnitId;
use fa_policy::{Approval, Op, Profile};
use fa_statements::AccountBalance;
use fa_time::DateDay;
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq};

use super::super::multi_book::{BookSnapshot, GroupAdjustmentMember, GroupAdjustments};
use super::{encoding, refused, translation};
use crate::{BookError, Outcome};

const SOURCE_DOMAIN: &[u8] = b"fa:native-group-adjustments:v1";
pub(super) const RESERVED_ROLES: &[&str] = &[
    "intercompany",
    "intercompany_activity",
    "investment_in_subsidiary",
    "contributed_capital",
    "retained_earnings",
    "noncontrolling_interest",
    "noncontrolling_interest_income",
];

fn corrupt(message: impl Into<String>) -> BookError {
    KernelError::Corrupt(format!("native group adjustments: {}", message.into())).into()
}

fn approval_refusal() -> Refusal {
    refused(
        "every group top-side adjustment and reversal needs a retained independent Human approval of its exact proposal; approve the review before posting it",
    )
}

/// Recheck an approval at the entry's publication coordinate. A later policy
/// activation must not invalidate an originally approved historical report.
fn approved_at<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    entry: &Entry,
    recorded_at: CommitSeq,
) -> Outcome<Vec<Vec<u8>>> {
    if entry.approvals.is_empty() {
        return Ok(Err(approval_refusal()));
    }
    let root = db
        .vertex_at(book_root(), recorded_at)
        .map_err(KernelError::from)?
        .ok_or_else(|| corrupt("the posted entry has no historical book root"))?;
    let epoch = match prop(&root, property::SECURITY_POLICY_EPOCH) {
        None => 0,
        Some(CanonicalScalar::Int(epoch)) => {
            u64::try_from(*epoch).map_err(|_| corrupt("negative historical policy epoch"))?
        }
        _ => return Err(corrupt("historical policy epoch is not an integer")),
    };
    let mut humans = BTreeSet::new();
    let mut records = Vec::with_capacity(entry.approvals.len());
    for (index, cited) in entry.approvals.iter().enumerate() {
        cx.query().checkpoint().map_err(BookError::Context)?;
        let row = db
            .vertex_at(cited.approval_vid, recorded_at)
            .map_err(KernelError::from)?
            .ok_or_else(|| corrupt("a cited historical approval is absent"))?;
        if row.labels.as_slice() != [label::APPROVAL]
            || row.created_at >= recorded_at
            || !crate::statement_definition::original(db, &row)?
        {
            return Err(corrupt(
                "a cited approval is not its original preceding record",
            ));
        }
        let encoded = bytes(&row, property::FA_PAYLOAD, "group adjustment approval")?;
        let approval =
            Approval::decode(&encoded).map_err(|error| corrupt(format!("approval: {error}")))?;
        if fa_journal::policy::approval_vid(
            approval.book_id,
            approval.principal,
            &approval.approved_proposal_digest,
            approval.security_policy_epoch,
        ) != row.vid
            || approval
                .check_binding(
                    index,
                    &cited.approved_digest,
                    &entry.proposal_digest,
                    book.book_id,
                    epoch,
                )
                .is_err()
            || approval.profile != Profile::Human
            || approval.op != Op::Approve
            || approval.principal == entry.proposal.principal_ref
            || !humans.insert(approval.principal)
        {
            return Ok(Err(approval_refusal()));
        }
        records.push(encoded);
    }
    Ok(Ok(records))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn read<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    period: &PeriodRow,
    reporting_unit: UnitId,
    through: DateDay,
    at: CommitSeq,
    entities: &BTreeMap<&str, Id128>,
    roles: &AccountRoles,
    cta_accounts: &BTreeSet<u128>,
) -> Outcome<Option<GroupAdjustments>> {
    let stock = fa_registers::fold_functional_stock(db, book, through, Some(at))?;
    if stock
        .pending
        .iter()
        .any(|cell| cell.debits != 0 || cell.credits != 0)
    {
        return Ok(Err(refused(
            "the consolidation book has pending top-side activity; resolve it before consolidating the reporting book",
        )));
    }
    let entries = fa_registers::entries_at(db, book, at)?;
    let by_id: BTreeMap<_, _> = entries
        .iter()
        .map(|(vid, entry, recorded)| (*vid, (entry, *recorded)))
        .collect();
    let mut selected: Vec<_> = entries
        .iter()
        .filter(|(_, entry, _)| {
            entry.proposal.class != EntryClass::PENDING
                && !entry.proposal.legs.is_empty()
                && entry.proposal.effective_date <= through
        })
        .collect();
    if selected.is_empty() {
        return Ok(Ok(None));
    }
    selected.sort_by_key(|(vid, _, recorded)| (*recorded, *vid));
    let mut origins = BTreeMap::new();
    let mut evidence = Vec::with_capacity(selected.len());
    for (vid, entry, recorded) in selected {
        cx.query().checkpoint().map_err(BookError::Context)?;
        let proposal = &entry.proposal;
        let original = translation::entry_origin(*vid, &by_id, &mut origins)?;
        let Some((root, _)) = by_id.get(&original.root) else {
            return Err(corrupt("a top-side reversal has no immutable root"));
        };
        if !matches!(
            proposal.class,
            EntryClass::ADJUSTING | EntryClass::RECLASSIFICATION | EntryClass::REVERSAL
        ) || !matches!(
            original.class,
            EntryClass::ADJUSTING | EntryClass::RECLASSIFICATION
        ) || !matches!(root.proposal.origin, EntryOrigin::Intent { .. })
            || !matches!(proposal.origin, EntryOrigin::Intent { .. })
            || original.migration
            || original.date > through
        {
            return Ok(Err(refused(
                "group top-side activity must be native Intent-origin Adjusting or Reclassification entries, or their exact reversals; derived eliminations, Closing and imported history require their own source-bound consolidation law",
            )));
        }
        if proposal.evidence.is_empty() {
            return Ok(Err(refused(
                "group top-side adjustments require retained posting evidence",
            )));
        }
        if proposal
            .intercompany_pairs()
            .map_err(|error| corrupt(error.to_string()))?
            .is_some()
        {
            return Ok(Err(refused(
                "a group top-side adjustment cannot supply a same-book intercompany declaration in a cross-book run",
            )));
        }
        for leg in &proposal.legs {
            if leg.amount.unit != reporting_unit
                || leg.base_amount.is_some_and(|base| base != leg.amount)
            {
                return Ok(Err(refused(
                    "group top-side adjustments must be posted directly in the reporting currency, after member translation",
                )));
            }
            if leg.amount.mantissa != 0
                && (RESERVED_ROLES
                    .iter()
                    .any(|role| roles.holds(leg.account_ref, role))
                    || cta_accounts.contains(&leg.account_ref.0))
            {
                return Ok(Err(refused(
                    "group top-side adjustments cannot change intercompany, investment, capital, retained-earnings, NCI or CTA accounts; these require dedicated source-bound consolidation derivations",
                )));
            }
        }
        let approvals = match approved_at(db, cx, book, entry, *recorded)? {
            Ok(approvals) => approvals,
            Err(refusal) => return Ok(Err(refusal)),
        };
        evidence.push((*vid, *recorded, entry.entry_digest, approvals));
    }
    let definition = fa_statements::StatementDefinition::embedded("income-statement")
        .map_err(|error| corrupt(format!("income definition: {error}")))?;
    let income = fa_registers::fold_period_functional_excluding_classes(
        db,
        book,
        &period.code,
        Some(at),
        definition.excluded_classes(),
    )?;
    if stock.base_unit != reporting_unit || income.base_unit != stock.base_unit {
        return Err(corrupt("functional group adjustment unit drift"));
    }
    let mut members: BTreeMap<Id128, GroupAdjustmentMember> = BTreeMap::new();
    for cell in &stock.cells {
        let Some(entity) = cell
            .key
            .entity
            .as_deref()
            .and_then(|code| entities.get(code))
        else {
            return Err(corrupt(
                "a group top-side posting has no declared legal entity",
            ));
        };
        members
            .entry(*entity)
            .or_insert_with(|| GroupAdjustmentMember {
                entity_id: *entity,
                stock: Vec::new(),
                income: Vec::new(),
            })
            .stock
            .push(AccountBalance {
                account_id: cell.key.account.0,
                unit_id: cell.key.unit_id,
                debits: cell.debits,
                credits: cell.credits,
            });
    }
    for cell in &income.cells {
        let Some(entity) = cell
            .key
            .entity
            .as_deref()
            .and_then(|code| entities.get(code))
        else {
            return Err(corrupt(
                "group top-side income has no declared legal entity",
            ));
        };
        members
            .entry(*entity)
            .or_insert_with(|| GroupAdjustmentMember {
                entity_id: *entity,
                stock: Vec::new(),
                income: Vec::new(),
            })
            .income
            .push(AccountBalance {
                account_id: cell.key.account.0,
                unit_id: cell.key.unit_id,
                debits: cell.debits,
                credits: cell.credits,
            });
    }
    let mut writer = Writer::new();
    writer
        .fixed(&book.book_id.0)
        .u64(at.0)
        .str(&period.code)
        .i32(period.start.0)
        .i32(through.0)
        .fixed(&stock.fold_digest)
        .fixed(&income.fold_digest)
        .list(&evidence, |writer, (vid, recorded, digest, approvals)| {
            writer
                .u128(vid.0)
                .u64(recorded.0)
                .fixed(digest)
                .list(approvals, |writer, approval| {
                    writer.bytes(approval);
                });
        });
    Ok(Ok(Some(GroupAdjustments {
        snapshot: BookSnapshot {
            book_id: book.book_id,
            branch_id: Id128::TRUNK,
            known_at: at.0,
            period: period.code.clone(),
            effective_from: period.start,
            effective_through: through,
            source_digest: Oid(domain_digest(
                SOURCE_DOMAIN,
                &[&writer.finish().map_err(encoding)?],
            )),
        },
        members: members.into_values().collect(),
    })))
}
