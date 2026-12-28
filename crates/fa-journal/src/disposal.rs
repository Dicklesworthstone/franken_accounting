//! Source-bound inventory and securities lot disposal (plan §6.5).
//!
//! A disposal is an ordinary, evidence-bearing posting whose quantity and
//! cost applications are recomputed from immutable history under the account's
//! journaled lot policy. The native application mirrors still provide the
//! point-conflict witnesses. The complete observation prefix also remains
//! guarded: a newly acquired earlier FIFO layer cannot escape an old plan.
//!
//! This profile handles debit-normal asset lots with native quantities and
//! cost in the book's functional unit. Each disposal selects one complete
//! dimension set; quantity and cost never cross those partitions. Foreign-valued
//! layers still require their own valuation contract. Reversals
//! restore the recorded applications, never a newly priced disposal.
//!
//! Paperwork arrives out of order, so a disposal draws on the lots that were
//! on hand on its own effective date: acquisitions dated later are left out.
//! It is refused when a later relief of those lots still stands, or when a
//! later undo changed what stood on that date.

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_model::entry::LOT_DISPOSAL_EXTENSION;
use fa_model::lot_disposal::LotDisposalBasis;
use fa_model::symbols::label;
use fa_model::{
    AccountType, Entry, EntryClass, EntryPayload, EntryRef, Id128, LegPayload, Settlement,
    SupersessionKind, entry_vid,
};
use fa_money::{
    Amount, LotCandidate, LotError, LotLaw, LotReliefOutcome, Side, UnitId, UnitKind, relieve_lots,
};
use fa_policy::{Capability, Op, Reach};
use fa_time::DateDay;
use fgdb::{Database, WriteTxn, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::chart::lots::{StoredLotPolicy, policy_at, witness_policy};
use crate::genesis::BookContext;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LotDisposalRequest {
    pub account: VId,
    /// Exact acquisition partition, never a partial filter. Empty selects only
    /// dimensionless lots and retains the original v1 basis encoding.
    pub dimensions: Vec<(u32, VId)>,
    pub quantity: Amount,
    pub quantity_offset_account: VId,
    pub cost_offset_account: VId,
    /// Ordered, digest-bound acquisition quantity legs for SpecificId only.
    pub specific_ids: Vec<(EntryRef, u16)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedLotDisposal {
    basis: LotDisposalBasis,
    outcome: LotReliefOutcome,
    proposal: EntryPayload,
}

impl PreparedLotDisposal {
    pub fn basis(&self) -> &LotDisposalBasis {
        &self.basis
    }
    pub fn outcome(&self) -> &LotReliefOutcome {
        &self.outcome
    }
    pub fn proposal(&self) -> &EntryPayload {
        &self.proposal
    }
    pub fn into_proposal(self) -> EntryPayload {
        self.proposal
    }

    /// Bind effects to their counterfactual context. This grants no posting
    /// authority: only the private scenario factory may admit them.
    pub fn bind_scenario(
        mut self,
        scenario: fa_model::lot_disposal::LotDisposalScenario,
    ) -> Result<Self, fa_model::EntryError> {
        self.basis.scenario = Some(scenario);
        self.proposal.set_lot_disposal_basis(&self.basis)?;
        Ok(self)
    }
}

const LOT_CITE: &str =
    "plan §6.5 (journal-derived lot relief under the account's retained lot policy)";

fn invalid(detail: impl core::fmt::Display) -> Refusal {
    Refusal::new(
        code::SETTLE_SHAPE,
        exit::REFUSAL,
        detail.to_string(),
        LOT_CITE,
        "inspect `fa gl lots --account <code>` and prepare `fa dispose` under the journaled policy; never supply a cost plug or edit the derived applications",
    )
}

pub(crate) fn unsupported_batch() -> Refusal {
    Refusal::new(
        code::CLASS_NOT_IMPLEMENTED,
        exit::REFUSAL,
        "this compound operation cannot combine source-bound lot disposals",
        "plan §5.8–5.10 / §6.5 (the complete lot population is an aggregate dependency)",
        "use native plans, an independent atomic batch or native draft, or a disposal bound to its scenario's private scratch replay; keep ordinary postings outside all lot sources and disposal offsets outside other lot sources; dependent batches and cases remain unsupported",
    )
}

pub(crate) fn has_basis(proposal: &EntryPayload) -> bool {
    proposal
        .extensions
        .iter()
        .any(|(tag, _)| *tag == LOT_DISPOSAL_EXTENSION)
}

/// Current authority precedes the complete-history observation. A caller's
/// request fields alone do not grant access to another account's lots.
pub(crate) fn authorize<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<()> {
    if let Err(denial) = fa_policy::admit_read(capability, capability.holder(), book.book_id)
        .and_then(|()| fa_policy::reach(capability, &Reach::whole_book(true), None))
        .and_then(|()| {
            fa_policy::require(capability, Op::Post, "preparing source-bound lot disposal")
        })
    {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    Ok(crate::policy::current_at(db, book, capability)?.map(|_| ()))
}

/// Derive a reviewed posting from the retained policy and acquisition/application
/// history. No caller-provided cost or mutable register is an input.
pub fn prepare_lot_disposal<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: &LotDisposalRequest,
    template: EntryPayload,
) -> Outcome<PreparedLotDisposal> {
    prepare_lot_disposal_with_admission(
        db,
        cx,
        book,
        DisposalAdmission::Read(capability),
        request,
        None,
        template,
        false,
    )
}

/// Derive a sales invoice posting whose cost-of-goods and inventory relief legs
/// are computed from capitalized lot cost under the account's retained lot
/// policy and appended atomically to the invoice's balanced revenue legs
/// (`fa-txgy.5`).
///
/// The template must carry non-empty, self-balanced revenue/receivable legs
/// that touch no governed lot account and neither offset account in `request`,
/// and carry no `settles` or `base_amount`.
pub fn prepare_invoice_with_lot_relief<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: &LotDisposalRequest,
    template: EntryPayload,
) -> Outcome<PreparedLotDisposal> {
    prepare_lot_disposal_with_admission(
        db,
        cx,
        book,
        DisposalAdmission::Read(capability),
        request,
        None,
        template,
        true,
    )
}

/// Admit the explicit disposal request before its source history is hydrated
/// or observed. The requested quantity is an effect even while its empty
/// template has no legs; the source-derived cost is checked after derivation.
pub fn admit_draft_request<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    admission: &crate::draft::DraftSourceAdmission,
    request: &LotDisposalRequest,
    template: &EntryPayload,
) -> Outcome<()> {
    admit_draft_request_with_companions(db, book, admission, request, template, false)
}

/// Admit an invoice-with-lot-relief request in a confined draft before its
/// source lot history is observed. Both the declared invoice legs and the
/// requested disposal quantity are admitted up front; the derived cost relief
/// is admitted on the complete combined entry before it leaves this boundary.
pub fn admit_draft_invoice_relief_request<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    admission: &crate::draft::DraftSourceAdmission,
    request: &LotDisposalRequest,
    template: &EntryPayload,
) -> Outcome<()> {
    admit_draft_request_with_companions(db, book, admission, request, template, true)
}

fn admit_draft_request_with_companions<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    admission: &crate::draft::DraftSourceAdmission,
    request: &LotDisposalRequest,
    template: &EntryPayload,
    allow_companion_legs: bool,
) -> Outcome<()> {
    if let Err(refusal) = admission.admit_proposal(db, book, template)? {
        return Ok(Err(refusal));
    }
    // The template has no legs for the three accounts the request names.
    let capability = admission.capability();
    let current = match crate::policy::current_at(db, book, capability)? {
        Ok(current) => current,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let scope = crate::policy::account_scope(db, book, &current)?;
    if let Err(denial) = fa_policy::admit::reach_accounts(
        capability,
        Some(&[
            request.account,
            request.quantity_offset_account,
            request.cost_offset_account,
        ]),
        scope.as_ref(),
    ) {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    let mut legs = Vec::with_capacity(if allow_companion_legs {
        template.legs.len().saturating_add(1)
    } else {
        1
    });
    if allow_companion_legs {
        for leg in &template.legs {
            legs.push((leg.amount.unit, leg.amount.mantissa));
        }
    }
    legs.push((request.quantity.unit, request.quantity.mantissa));
    Ok(fa_policy::admit_base_for_plan(
        admission.capability(),
        &fa_policy::Intent {
            principal: template.principal_ref,
            trunk: true,
            op: Op::Post,
            book: book.book_id,
            legs: &legs,
        },
    )
    .map_err(|denial| crate::policy::refusal_in(book, &denial)))
}

/// Derive a reviewed disposal for the planner's own explicitly confined
/// draft. This shares the complete source reconstruction with ordinary
/// preparation and returns only admitted effects, never a reusable read grant.
pub fn prepare_lot_disposal_in_draft<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    admission: &crate::draft::DraftSourceAdmission,
    request: &LotDisposalRequest,
    template: EntryPayload,
) -> Outcome<PreparedLotDisposal> {
    prepare_lot_disposal_with_admission(
        db,
        cx,
        book,
        DisposalAdmission::Draft(admission),
        request,
        None,
        template,
        false,
    )
}

/// Derive a reviewed sales invoice with atomic lot cost-of-goods relief inside
/// the planner's confined draft (`fa-txgy.5`).
pub fn prepare_invoice_with_lot_relief_in_draft<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    admission: &crate::draft::DraftSourceAdmission,
    request: &LotDisposalRequest,
    template: EntryPayload,
) -> Outcome<PreparedLotDisposal> {
    prepare_lot_disposal_with_admission(
        db,
        cx,
        book,
        DisposalAdmission::Draft(admission),
        request,
        None,
        template,
        true,
    )
}

/// Resolve explicit acquisition selectors inside the admitted draft factory.
/// Only the completed, digest-bound disposal leaves this boundary; selecting
/// a target never grants an entry read or exposes its other legs.
pub fn prepare_lot_disposal_targets_in_draft<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    admission: &crate::draft::DraftSourceAdmission,
    request: &LotDisposalRequest,
    targets: &[(VId, u16)],
    template: EntryPayload,
) -> Outcome<PreparedLotDisposal> {
    prepare_lot_disposal_with_admission(
        db,
        cx,
        book,
        DisposalAdmission::Draft(admission),
        request,
        Some(targets),
        template,
        false,
    )
}

/// Resolve explicit `SpecificId` lot selectors for a sales invoice with atomic
/// cost-of-goods relief inside the planner's confined draft (`fa-txgy.5`).
pub fn prepare_invoice_with_lot_relief_targets_in_draft<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    admission: &crate::draft::DraftSourceAdmission,
    request: &LotDisposalRequest,
    targets: &[(VId, u16)],
    template: EntryPayload,
) -> Outcome<PreparedLotDisposal> {
    prepare_lot_disposal_with_admission(
        db,
        cx,
        book,
        DisposalAdmission::Draft(admission),
        request,
        Some(targets),
        template,
        true,
    )
}

/// Build the balanced acquisition legs for one governed inventory lot whose
/// capitalized cost equals `purchase_cost + Σ landed_cost_credits`
/// (`fa-txgy.1` / `fa-txgy.3` / `fa-txgy.5`).
///
/// Produces one native quantity debit + one total capitalized base-cost debit
/// on `inventory_account` paired with `quantity_offset_account`, the vendor
/// `purchase_cost_account`, and every landed-cost clearing credit so the lot
/// enters `fa-journal::disposal` with its full capitalized cost basis.
pub fn capitalized_lot_acquisition_legs(
    inventory_account: VId,
    quantity_offset_account: VId,
    quantity: Amount,
    purchase_cost_account: VId,
    purchase_cost: Amount,
    landed_cost_credits: &[(VId, Amount)],
    dimensions: &[(u32, VId)],
) -> Result<Vec<LegPayload>, Refusal> {
    if quantity.mantissa <= 0 || purchase_cost.mantissa <= 0 {
        return Err(invalid(
            "lot acquisition quantity and purchase cost must both be strictly positive",
        ));
    }
    if quantity.unit == purchase_cost.unit {
        return Err(invalid(
            "lot acquisition quantity unit must differ from purchase cost base unit",
        ));
    }
    if inventory_account == quantity_offset_account || inventory_account == purchase_cost_account {
        return Err(invalid(
            "lot acquisition offset accounts must differ from the inventory account",
        ));
    }
    let mut total_capitalized = purchase_cost;
    for &(clearing_account, amount) in landed_cost_credits {
        if clearing_account == inventory_account {
            return Err(invalid(
                "landed-cost clearing account must differ from the inventory account",
            ));
        }
        if amount.unit != purchase_cost.unit || amount.mantissa <= 0 {
            return Err(invalid(
                "each capitalized landed-cost component must be strictly positive in the lot's base cost unit",
            ));
        }
        total_capitalized = total_capitalized
            .checked_add(amount)
            .map_err(|_| invalid("capitalized lot cost overflow"))?;
    }
    let mut legs = Vec::with_capacity(4 + landed_cost_credits.len());
    legs.push(LegPayload::simple(Side::Debit, inventory_account, quantity));
    legs.push(LegPayload::simple(
        Side::Credit,
        quantity_offset_account,
        quantity,
    ));
    legs.push(LegPayload::simple(
        Side::Debit,
        inventory_account,
        total_capitalized,
    ));
    legs.push(LegPayload::simple(
        Side::Credit,
        purchase_cost_account,
        purchase_cost,
    ));
    for &(clearing_account, amount) in landed_cost_credits {
        legs.push(LegPayload::simple(Side::Credit, clearing_account, amount));
    }
    for leg in &mut legs {
        leg.dimension_set = dimensions.to_vec();
    }
    Ok(legs)
}

fn validate_companion_invoice_legs(
    companion_legs: &[LegPayload],
    lot_account: VId,
    quantity_offset_account: VId,
    cost_offset_account: VId,
) -> Result<(), Refusal> {
    if companion_legs.is_empty() {
        return Ok(());
    }
    for leg in companion_legs {
        if leg.account_ref == lot_account
            || leg.account_ref == quantity_offset_account
            || leg.account_ref == cost_offset_account
        {
            return Err(invalid(
                "invoice companion legs must not touch the governed lot account or its quantity/cost relief offset accounts",
            ));
        }
        if !leg.settles.is_empty() || leg.base_amount.is_some() {
            return Err(invalid(
                "invoice companion legs beside source-bound lot relief cannot carry settlements or foreign base valuations",
            ));
        }
    }
    let totals = EntryPayload::fold_unit_totals(companion_legs).map_err(invalid)?;
    if totals.iter().any(|t| t.debits != t.credits) {
        return Err(invalid(
            "invoice companion legs beside source-bound lot relief must balance strictly per unit on their own",
        ));
    }
    Ok(())
}

enum DisposalAdmission<'a> {
    Read(&'a Capability),
    Draft(&'a crate::draft::DraftSourceAdmission),
}

#[allow(clippy::too_many_arguments)]
fn prepare_lot_disposal_with_admission<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    admission: DisposalAdmission<'_>,
    request: &LotDisposalRequest,
    targets: Option<&[(VId, u16)]>,
    mut template: EntryPayload,
    allow_companion_legs: bool,
) -> Outcome<PreparedLotDisposal> {
    let (capability, draft) = match admission {
        DisposalAdmission::Read(capability) => (capability, None),
        DisposalAdmission::Draft(admission) => (admission.capability(), Some(admission)),
    };
    cx.query().with_restriction(|| {
        let authorized = match draft {
            Some(admission) => admit_draft_request_with_companions(
                db,
                book,
                admission,
                request,
                &template,
                allow_companion_legs,
            )?,
            None => authorize(db, book, capability)?,
        };
        if let Err(refusal) = authorized {
            return Ok(Err(refusal));
        }
        let legs_shape_ok = if allow_companion_legs {
            if template.legs.is_empty() {
                false
            } else {
                let folded = EntryPayload::fold_unit_totals(&template.legs).ok();
                template.unit_totals.is_empty()
                    || folded.as_deref() == Some(template.unit_totals.as_slice())
            }
        } else {
            template.legs.is_empty() && template.unit_totals.is_empty()
        };
        if template.book_id != book.book_id
            || template.branch_id != Id128::TRUNK
            || template.principal_ref != capability.holder()
            || template.class != EntryClass::ORIGINAL
            || !legs_shape_ok
            || template.base_totals.is_some()
            || template.control.is_some()
            || template.pending.is_some()
            || !template.supersession.is_empty()
            || !template.extensions.is_empty()
        {
            return Ok(Err(invalid(if allow_companion_legs {
                "invoice lot relief requires an Original template with balanced companion revenue legs for the acting principal"
            } else {
                "lot disposal requires an empty Original template for the acting principal"
            })));
        }
        if allow_companion_legs
            && let Err(refusal) = validate_companion_invoice_legs(
                &template.legs,
                request.account,
                request.quantity_offset_account,
                request.cost_offset_account,
            )
        {
            return Ok(Err(refusal));
        }
        let head = db.frontier()?;
        let id = entry_vid(
            book.book_id,
            &template.principal_ref.0.to_le_bytes(),
            &template.idempotency_key,
        );
        // An exact retry must reproduce the original law calculation even
        // after subsequent acquisitions, applications, reversals or policy
        // changes. Ordinary semantic-key admission judges the complete bytes.
        let at = match crate::post::read_entry_at(db, id, head)? {
            Some((prior, _))
                if prior.proposal.class != EntryClass::REVERSAL && has_basis(&prior.proposal) =>
            {
                prior
                    .proposal
                    .lot_disposal_basis()
                    .map_err(|error| KernelError::Corrupt(error.to_string()))?
                    .ok_or_else(|| KernelError::Corrupt("disposal lost its basis".into()))?
                    .known_at
            }
            _ => head,
        };
        if allow_companion_legs {
            for leg in &template.legs {
                if policy_at(db, book, leg.account_ref, at)?.is_some() {
                    return Ok(Err(invalid(
                        "invoice companion legs must not touch any governed lot account",
                    )));
                }
            }
        }
        let Some(policy) = policy_at(db, book, request.account, at)? else {
            if db.vertex_at(request.account, at)?.is_none() {
                return Ok(Err(Refusal::unknown_account(request.account, at)));
            }
            return Ok(Err(invalid(
                "the lot account has no journaled lot policy at this prefix",
            )));
        };
        // At the head, because an offset account may be newer than the prefix
        // an exact retry is derived at.
        for account in [request.quantity_offset_account, request.cost_offset_account] {
            if db.vertex_at(account, head)?.is_none() {
                return Ok(Err(Refusal::unknown_account(account, head)));
            }
        }
        let mut basis = LotDisposalBasis {
            scenario: None,
            account: request.account,
            dimensions: request.dimensions.clone(),
            quantity: request.quantity,
            quantity_offset_account: request.quantity_offset_account,
            cost_offset_account: request.cost_offset_account,
            specific_ids: request.specific_ids.clone(),
            known_at: at,
            policy: policy.entry,
            law: policy.policy.law,
            regime: policy.policy.regime,
            rounding_law: policy.policy.rounding_law,
        };
        let derived = match derive(
            db,
            cx,
            book,
            &basis,
            &policy,
            template.effective_date,
            targets,
        )? {
            Ok(value) => value,
            Err(refusal) if draft.is_some() => {
                return Ok(Err(without_later_entry(refusal, template.effective_date)));
            }
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Some(specific_ids) = derived.resolved_targets {
            basis.specific_ids = specific_ids;
        }
        template.legs.extend(derived.legs);
        template.unit_totals = EntryPayload::fold_unit_totals(&template.legs)
            .map_err(|error| KernelError::Corrupt(error.to_string()))?;
        if let Err(error) = template
            .set_lot_disposal_basis(&basis)
            .and_then(|()| template.validate())
        {
            return Ok(Err(invalid(error)));
        }
        if let Some(admission) = draft
            && let Err(refusal) = admission.admit_derived_proposal(db, book, &template)?
        {
            return Ok(Err(refusal));
        }
        Ok(Ok(PreparedLotDisposal {
            basis,
            outcome: derived.outcome,
            proposal: template,
        }))
    })
}

fn matching_policy(basis: &LotDisposalBasis, policy: &StoredLotPolicy) -> bool {
    basis.policy == policy.entry
        && basis.account == policy.policy.account
        && basis.law == policy.policy.law
        && basis.regime == policy.policy.regime
        && basis.rounding_law == policy.policy.rounding_law
}

/// Apply the source-bound law after outcome recognition, while retaining the
/// policy point witness in the transaction that publishes the entry.
pub(crate) fn validate_post<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    proposal: &EntryPayload,
    admission: crate::post::Admission,
) -> Outcome<()> {
    let basis = match proposal.lot_disposal_basis() {
        Ok(value) => value,
        Err(error) => return Ok(Err(invalid(error))),
    };
    if let Some(basis) = &basis {
        let admitted = match (basis.scenario.as_ref(), admission) {
            (Some(scope), crate::post::Admission::ScratchScenario(token)) => {
                token.admits_lot(scope)
            }
            (None, crate::post::Admission::ScratchScenario(_)) => false,
            (None, _) => true,
            (Some(_), _) => false,
        };
        if !admitted {
            return Ok(Err(invalid(
                "a scenario lot disposal can post only in its bound scratch materialization; trunk and other scenarios cannot import it",
            )));
        }
    }
    // The target's exact side-swap and recorded UNSETTLES are checked by the
    // existing reversal pipeline, including extension equality below it.
    if proposal.class == EntryClass::REVERSAL {
        return Ok(Ok(()));
    }
    let accounts: BTreeSet<_> = proposal.legs.iter().map(|leg| leg.account_ref).collect();
    let base = crate::genesis::read_book_spec_at(db, txn.basis())?
        .ok_or_else(|| KernelError::Corrupt("lot admission has no book".into()))?
        .base_unit;
    let mut selected = None;
    let mut other_governed = false;
    for account in accounts {
        let Some(policy) = witness_policy(txn, db, book, account)? else {
            continue;
        };
        if basis.as_ref().is_some_and(|basis| basis.account == account) {
            selected = Some(policy);
        } else {
            other_governed = true;
            if let Err(refusal) = acquisition_shape(book, proposal, account, base) {
                return Ok(Err(refusal));
            }
        }
    }
    let Some(basis) = basis else {
        return Ok(Ok(()));
    };
    if other_governed {
        return Ok(Err(invalid(
            "lot disposal or invoice relief cannot touch a second governed lot account in the same posting",
        )));
    }
    if proposal.class != EntryClass::ORIGINAL
        || proposal.base_totals.is_some()
        || proposal.control.is_some()
        || proposal.pending.is_some()
        || !proposal.supersession.is_empty()
        || proposal.extensions.len() != 1
    {
        return Ok(Err(invalid(
            "lot disposal belongs only to an otherwise native Original posting",
        )));
    }
    let Some(policy) = selected else {
        return Ok(Err(invalid(
            "the bound lot account has no current journaled lot policy",
        )));
    };
    if !matching_policy(&basis, &policy) {
        return Ok(Err(invalid(
            "the lot law or policy handle differs from the account's retained policy",
        )));
    }
    let draft = matches!(
        admission,
        crate::post::Admission::PlanDraft(_)
            | crate::post::Admission::Promote(_)
            | crate::post::Admission::ScratchDraft(_)
    );
    // Native plans retain their exact-prefix law. An admitted draft must
    // survive its own Plan records, but never silently refresh its reviewed
    // proposal: the complete historical source is compared below with a new
    // derivation at this transaction's actual prefix.
    if (!draft || basis.known_at > txn.basis())
        && let Err(refusal) = crate::post::check_aggregate_basis(basis.known_at, txn.basis())
    {
        return Ok(Err(refusal));
    }
    // The point-read projection is a conflict witness, not independent
    // authority. Reconstruct the latest immutable control once before using
    // it to judge the complete historical lot population.
    let Some(retained_policy) = policy_at(db, book, basis.account, basis.known_at)? else {
        return Ok(Err(invalid(
            "the disposal policy was absent at its observation prefix",
        )));
    };
    let retained = match cx.query().with_restriction(|| {
        derive(
            db,
            cx,
            book,
            &basis,
            &retained_policy,
            proposal.effective_date,
            None,
        )
    })? {
        Ok(value) => value,
        Err(refusal) if draft => {
            return Ok(Err(without_later_entry(refusal, proposal.effective_date)));
        }
        Err(refusal) => return Ok(Err(refusal)),
    };
    let Some(prefix_len) = proposal.legs.len().checked_sub(retained.legs.len()) else {
        return Ok(Err(invalid(
            "the disposal legs, cost relief or application targets differ from the journal-derived lot law",
        )));
    };
    let (companion_legs, relief_legs) = proposal.legs.split_at(prefix_len);
    if relief_legs != retained.legs.as_slice() {
        return Ok(Err(invalid(
            "the disposal legs, cost relief or application targets differ from the journal-derived lot law",
        )));
    }
    if let Err(refusal) = validate_companion_invoice_legs(
        companion_legs,
        basis.account,
        basis.quantity_offset_account,
        basis.cost_offset_account,
    ) {
        return Ok(Err(refusal));
    }
    if draft && basis.known_at != txn.basis() {
        let mut current_basis = basis.clone();
        current_basis.known_at = txn.basis();
        let current = match cx.query().with_restriction(|| {
            derive(
                db,
                cx,
                book,
                &current_basis,
                &policy,
                proposal.effective_date,
                None,
            )
        })? {
            Ok(value) => value,
            Err(refusal) => {
                return Ok(Err(without_later_entry(refusal, proposal.effective_date)));
            }
        };
        if current.source != retained.source || current.legs != retained.legs {
            return Ok(Err(Refusal::new(
                code::PLAN_INVALIDATED,
                exit::CONFLICT,
                "the draft's complete lot source changed after the retained disposal review",
                "plan §5.10 / §6.5 (retained lot sources and reviewed effects)",
                "review the current lot population and prepare a new draft; a source posting followed by its reversal still changes the retained history",
            )));
        }
    }
    Ok(Ok(()))
}

/// Prevent an unbound credit or an application on a governed account from
/// bypassing the lot law. New native acquisitions must remain unambiguous
/// quantity/cost pairs, rather than stranding an unpaired cost adjustment.
fn acquisition_shape(
    book: &BookContext,
    proposal: &EntryPayload,
    account: VId,
    base: UnitId,
) -> Result<(), Refusal> {
    let legs: Vec<_> = proposal
        .legs
        .iter()
        .filter(|leg| leg.account_ref == account)
        .collect();
    if legs.is_empty() {
        return Ok(());
    }
    // Shares bought for a foreign currency are one valued entry on an account
    // without a lot policy (fa-grdf). The lot law here does not take one yet
    // (fa-nr9h), and the same purchase works as two entries.
    if proposal.base_totals.is_some() {
        return Err(Refusal::new(
            code::SETTLE_SHAPE,
            exit::REFUSAL,
            "a governed lot account takes no leg of an entry valued under an FX law yet (fa-nr9h)",
            "plan §5.2 (a lot's cost is a leg in the book's currency) and §6.5",
            "post the quantity and its cost in the book's currency as one native entry, and the currency paid through the conversion account as a second, valued entry",
        ));
    }
    if legs
        .iter()
        .any(|leg| leg.side != Side::Debit || !leg.settles.is_empty() || leg.base_amount.is_some())
    {
        return Err(invalid(
            "credits, applications and foreign-valued adjustments on a governed lot account require its supported source-bound disposal law",
        ));
    }
    let mut counts: BTreeMap<&[(u32, VId)], (usize, usize)> = BTreeMap::new();
    for leg in legs {
        let (quantities, costs) = counts.entry(&leg.dimension_set).or_default();
        if leg.amount.unit == base {
            *costs += 1;
        } else {
            *quantities += 1;
        }
        if leg.amount.unit != base
            && book.units.get(leg.amount.unit).is_none_or(|unit| {
                matches!(unit.kind, UnitKind::Currency { .. }) || unit.allows_single_sided()
            })
        {
            return Err(invalid(
                "lot quantities must be registered balanced noncurrency units",
            ));
        }
    }
    if counts
        .values()
        .any(|(quantities, costs)| *quantities == 0 || quantities != costs)
    {
        return Err(invalid(
            "a governed lot acquisition needs one native quantity debit and one base-cost debit per layer with identical complete dimensions",
        ));
    }
    Ok(())
}

struct DerivedDisposal {
    outcome: LotReliefOutcome,
    legs: Vec<LegPayload>,
    source: LotSource,
    resolved_targets: Option<Vec<(EntryRef, u16)>>,
}

#[derive(PartialEq, Eq)]
struct LotSource {
    book: crate::genesis::BookSpec,
    account: crate::rows::AccountRow,
    history: LotHistory,
}

fn derive<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    basis: &LotDisposalBasis,
    policy: &StoredLotPolicy,
    effective: DateDay,
    targets: Option<&[(VId, u16)]>,
) -> Outcome<DerivedDisposal> {
    cx.query()
        .checkpoint()
        .map_err(WriteTxnError::Interrupted)?;
    if basis.dimensions.len() > fa_model::limits::MAX_DIMENSIONS_PER_LEG
        || !fa_model::canon::strictly_ascending(&basis.dimensions, |(dimension, _)| *dimension)
    {
        return Ok(Err(invalid(
            "a lot partition requires a bounded complete dimension set strictly ordered by dimension id",
        )));
    }
    let Some(spec) = crate::genesis::read_book_spec_at(db, basis.known_at)? else {
        return Err(KernelError::Corrupt(
            "lot disposal has no retained book".into(),
        ));
    };
    if basis.quantity.unit == spec.base_unit
        || basis.quantity.mantissa <= 0
        || book.units.get(basis.quantity.unit).is_none_or(|unit| {
            matches!(unit.kind, UnitKind::Currency { .. }) || unit.allows_single_sided()
        })
    {
        return Ok(Err(invalid(
            "this lot profile requires a positive balanced noncurrency quantity",
        )));
    }
    if spec.entities.len() > 1
        && !basis
            .dimensions
            .iter()
            .any(|(dimension, _)| *dimension == fa_model::LEGAL_ENTITY_DIMENSION)
    {
        return Ok(Err(invalid(
            "a lot disposal in a multi-entity book must select its exact legal-entity dimension",
        )));
    }
    if basis.account == basis.quantity_offset_account || basis.account == basis.cost_offset_account
    {
        return Ok(Err(invalid(
            "quantity and cost offset accounts must differ from the lot account",
        )));
    }
    let Some(source_row) = db
        .vertex_at(basis.account, basis.known_at)?
        .filter(|row| row.labels.contains(&label::ACCOUNT))
    else {
        return Ok(Err(invalid(
            "the governed lot account is absent at this prefix",
        )));
    };
    let source = crate::rows::AccountRow::decode(&source_row)?;
    if !source.is_leaf {
        return Ok(Err(summary_lot_account(db, cx, book, basis, &source)?));
    }
    let changed = if source.account_type != AccountType::ASSET.0 {
        Some("is no longer an Asset account")
    } else if source.normal_balance != 0 {
        Some("is no longer debit-normal")
    } else if source.unit_policy != crate::genesis::UnitPolicy::AnyUnit {
        Some("no longer takes every unit")
    } else {
        None
    };
    if let Some(changed) = changed {
        return Ok(Err(Refusal::new(
            code::SETTLE_SHAPE,
            exit::REFUSAL,
            format!(
                "the governed lot {} {changed}; a lot policy relieves only a debit-normal Asset posting account that takes every unit, since it holds the goods and their cost together",
                source.shown()
            ),
            LOT_CITE,
            format!(
                "`fa gl lots --account {}` shows the lots it holds; no `fa dispose` can relieve them from it while it {changed}",
                source.code
            ),
        )
        .at("account", source.locus())));
    }
    if !matching_policy(basis, policy) {
        return Ok(Err(invalid(
            "the disposal does not bind its historical account policy",
        )));
    }
    let history = match read_lots(db, cx, book, basis, spec.base_unit, effective)? {
        Ok(history) => history,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let selectable: BTreeSet<_> = history
        .candidates
        .iter()
        .map(|lot| (lot.entry_id, lot.qty_ordinal))
        .collect();
    // Resolve only from this account's canonical, usable lot population. An
    // arbitrary selector is never decoded as an entry or used as a read grant.
    let resolved_targets = if let Some(targets) = targets {
        if !basis.specific_ids.is_empty()
            || targets.len() > fa_model::lot_disposal::MAX_SPECIFIC_LOTS
            || (basis.law != LotLaw::SpecificId && !targets.is_empty())
        {
            return Ok(Err(invalid(
                "use bounded acquisition selectors only with SpecificId, without a second digest-bound selection",
            )));
        }
        let mut resolved = Vec::with_capacity(targets.len());
        for &(vid, ordinal) in targets {
            if !selectable.contains(&(vid.0, ordinal)) {
                return Ok(Err(invalid("SpecificId acquisition target is unavailable")));
            }
            let Some(&entry_digest) = history.digests.get(&vid) else {
                return Err(KernelError::Corrupt("lot lost its source digest".into()));
            };
            resolved.push((EntryRef { vid, entry_digest }, ordinal));
        }
        Some(resolved)
    } else {
        None
    };
    let specific_ids = resolved_targets.as_deref().unwrap_or(&basis.specific_ids);
    for (target, ordinal) in specific_ids {
        if history.digests.get(&target.vid) != Some(&target.entry_digest)
            || !selectable.contains(&(target.vid.0, *ordinal))
        {
            return Ok(Err(invalid(
                "SpecificId names an acquisition quantity leg that is absent, exhausted, differently sealed or dated after this disposal",
            )));
        }
    }
    if (basis.law == LotLaw::SpecificId) == specific_ids.is_empty() {
        return Ok(Err(invalid(
            "SpecificId requires explicit acquisition targets; other lot laws derive their selection",
        )));
    }
    let ids: Vec<_> = specific_ids
        .iter()
        .map(|(target, ordinal)| (target.vid.0, *ordinal))
        .collect();
    let outcome = match relieve_lots(
        &history.candidates,
        basis.quantity.mantissa,
        basis.law,
        basis.regime,
        basis.rounding_law,
        (!ids.is_empty()).then_some(ids.as_slice()),
    ) {
        Ok(outcome) => outcome,
        // `fa gl lots` also lists goods acquired since and goods held under
        // other dimensions, so the shortage says for what it holds. Whether
        // there are such goods is not said: a confined preparer may not know.
        Err(LotError::OverRelief {
            requested,
            open_quantity,
        }) => {
            let requested = book.shown(basis.quantity.unit, requested);
            let open = book.shown(basis.quantity.unit, open_quantity);
            let mut refusal = invalid(format!(
                "{}: this disposes of {requested}, but only {open} is open on {}; goods acquired after that date, or held under other dimensions than the disposal names, do not count",
                source.shown(),
                effective.render(),
            ))
            .at("account", source.locus())
            .at("quantity", requested)
            .at("open", open);
            refusal.fix = "`fa gl lots --account <code>` lists the lots, each with its open quantity and its dimensions; ask for no more than is open, and name the lots' own dimensions with --dimension"
                .to_string();
            return Ok(Err(refusal));
        }
        Err(error) => return Ok(Err(invalid(error))),
    };
    let mut quantity = LegPayload::simple(Side::Credit, basis.account, basis.quantity);
    let mut cost = LegPayload::simple(
        Side::Credit,
        basis.account,
        Amount::new(spec.base_unit, outcome.total_relieved_cost),
    );
    for slice in &outcome.slices {
        let vid = VId(slice.entry_id);
        let target = EntryRef {
            vid,
            entry_digest: *history
                .digests
                .get(&vid)
                .ok_or_else(|| KernelError::Corrupt("lot law named an unobserved layer".into()))?,
        };
        if slice.relieved_quantity > 0 {
            quantity.settles.push(Settlement {
                target,
                ordinal: slice.qty_ordinal,
                amount: Amount::new(basis.quantity.unit, slice.relieved_quantity),
            });
        }
        if slice.relieved_cost > 0 {
            cost.settles.push(Settlement {
                target,
                ordinal: slice.cost_ordinal,
                amount: Amount::new(spec.base_unit, slice.relieved_cost),
            });
        }
    }
    if quantity.settles.len() > fa_model::limits::MAX_SETTLES_PER_LEG
        || cost.settles.len() > fa_model::limits::MAX_SETTLES_PER_LEG
    {
        return Ok(Err(invalid(format!(
            "disposal exceeds max_settles_per_leg {}; prepare smaller sequential disposals",
            fa_model::limits::MAX_SETTLES_PER_LEG
        ))));
    }
    let mut legs = vec![
        quantity,
        LegPayload::simple(Side::Debit, basis.quantity_offset_account, basis.quantity),
    ];
    if outcome.total_relieved_cost > 0 {
        legs.push(cost);
        legs.push(LegPayload::simple(
            Side::Debit,
            basis.cost_offset_account,
            Amount::new(spec.base_unit, outcome.total_relieved_cost),
        ));
    }
    for leg in &mut legs {
        leg.dimension_set = basis.dimensions.clone();
    }
    // A selected live-label population cannot prove that an acquisition or
    // another immutable Entry was not retired, relabeled or rewritten. Keep
    // ordered request/law refusals above, but authenticate the complete exact
    // prefix before any derived cost or source witness can escape. Recorded
    // retries retain their original prefix, independently of later damage.
    crate::entry_history::verify_entry_history(db, cx, book, Some(basis.known_at))?;
    Ok(Ok(DerivedDisposal {
        outcome,
        legs,
        resolved_targets,
        source: LotSource {
            book: spec,
            account: source,
            history,
        },
    }))
}

#[derive(PartialEq, Eq)]
struct LotHistory {
    candidates: Vec<LotCandidate>,
    digests: BTreeMap<VId, [u8; 32]>,
    /// Every visible source-account entry, including exhausted acquisitions,
    /// reversed applications and their undos. Equal balances alone must not
    /// make changed history equivalent to a retained disposal review.
    sources: Vec<(EntryRef, CommitSeq)>,
}

/// An effect dated after a disposal that the disposal would have changed, or
/// that changed the goods on hand on the disposal's date.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct LaterEffect {
    day: DateDay,
    entry: VId,
    /// The entry it undid. `None` for a relief of the same lots.
    undid: Option<VId>,
}

impl LaterEffect {
    fn blocks(self, effective: DateDay) -> Refusal {
        let (on, day) = (effective.render(), self.day.render());
        let entry = format!("{:032x}", self.entry.0);
        let (message, way_out) = match self.undid {
            None => (
                format!(
                    "this disposal is dated {on}, but entry `{entry}` already took goods from the same lots on {day}, at a cost worked out without this disposal"
                ),
                format!(
                    "reverse every relief of these lots dated after {on}, enter this disposal, then enter the others again in the order of their dates; if the goods really left on {day} or later, date it so"
                ),
            ),
            Some(undid) => (
                format!(
                    "this disposal is dated {on}, when entry `{:032x}` still stood; entry `{entry}` undid it on {day}",
                    undid.0
                ),
                format!(
                    "if the goods really left on {day} or later, date the disposal so; otherwise reverse that undo, enter this disposal, then correct the stock again"
                ),
            ),
        };
        Refusal::new(
            code::SETTLE_SHAPE,
            exit::REFUSAL,
            message,
            "plan §6.5 (a disposal draws on the lots on hand on its own effective date)",
            format!("`fa entry show {entry}` shows that entry; {way_out}"),
        )
        .at("effective_date", on)
        .at(LATER_ENTRY, entry)
        .at("later_date", day)
    }
}

const LATER_ENTRY: &str = "later_entry";
/// The reversals whose undo disposes of a summary's reopened lots again.
const REOPENED_BY: &str = "reopened_by";
/// The entries whose lots stay open on a summary after those undos.
const HELD_BY: &str = "held_by";
/// Marks every refusal of a disposal from a summary, so that a confined
/// draft is told only that the account is one.
const SUMMARY: &str = "summary_account";

/// A summary takes no new disposal (fa-wqkg). A lot account becomes one only
/// with no lot open on it (fa-udh9). After that only an exact Reversal or a
/// hold's Resolution reaches it (post/accounts.rs), so a lot open on it now
/// was reopened by reversing a disposal, revived by reversing the reversal of
/// its acquisition, or opened by a Resolution. Undoing the reversal of a
/// disposal disposes of its lots again: name each such reversal. Name the
/// entries whose lots stay open with no command: undoing an acquisition is
/// not a disposal, and a refusal does not invent the event (chart.rs).
fn summary_lot_account<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    basis: &LotDisposalBasis,
    source: &crate::rows::AccountRow,
) -> Result<Refusal, KernelError> {
    let promoted = crate::chart::read_at(db, book, basis.known_at)?
        .account_effectivity(basis.account)
        .and_then(|dates| dates.promoted_on)
        .map_or_else(String::new, |day| format!(" on {}", day.render()));
    let (entries, reversals) = lot_entries(db, cx, book, basis.known_at)?;
    let reopened = reopening_reversals(&entries, &reversals, basis.account)?;
    let listed = |vids: &[VId]| -> Vec<String> {
        vids.iter().map(|vid| format!("{:032x}", vid.0)).collect()
    };
    let held = listed(&reopened.held_by);
    let shows = held
        .iter()
        .map(|vid| format!("`fa entry show {vid}`"))
        .collect::<Vec<_>>()
        .join("; ");
    let shown = format!("`fa gl lots --account {}` shows its lots", source.code);
    let refusal = if reopened.undo.is_empty() && held.is_empty() {
        Refusal::new(
            code::SETTLE_SHAPE,
            exit::REFUSAL,
            format!(
                "{} became a summary account{promoted} and takes no new disposal, and no lot is open on it",
                source.shown()
            ),
            LOT_CITE,
            format!("{shown}; record the disposal on the posting account that holds the goods"),
        )
    } else if reopened.undo.is_empty() {
        Refusal::new(
            code::SETTLE_SHAPE,
            exit::REFUSAL,
            format!(
                "{} became a summary account{promoted} and takes no new disposal; lots are open on it, and no reversed disposal from it can be undone to take them back",
                source.shown()
            ),
            LOT_CITE,
            format!("{shown}; each entry that holds them shows how they reached it: {shows}"),
        )
    } else {
        let vids = listed(&reopened.undo);
        let commands = vids
            .iter()
            .map(|vid| format!("`fa reverse {vid} --reason <code>`"))
            .collect::<Vec<_>>()
            .join("; ");
        let rest = if held.is_empty() {
            String::new()
        } else {
            format!("; the lots of other entries stay open after that: {shows}")
        };
        Refusal::new(
            code::SETTLE_SHAPE,
            exit::REFUSAL,
            format!(
                "{} became a summary account{promoted} and takes no new disposal; lots open on it were reopened when their disposals were reversed",
                source.shown()
            ),
            LOT_CITE,
            format!(
                "undo the reversal that reopened them, which disposes of those lots again: {commands}{rest}; {shown}"
            ),
        )
        .at(REOPENED_BY, vids.join(","))
    };
    let refusal = if held.is_empty() {
        refusal
    } else {
        refusal.at(HELD_BY, held.join(","))
    };
    Ok(refusal
        .at("account", source.locus())
        .at(SUMMARY, source.locus()))
}

/// What the lots open on a summary allow.
struct Reopened {
    /// The head of each reversal chain that undid a disposal from the
    /// account, newest first, kept only while the lots open now can take
    /// that disposal's reliefs again: reversing the head brings the disposal
    /// back, and with it every relief it applied.
    undo: Vec<VId>,
    /// The entries with a lot still open after those undos, by id.
    held_by: Vec<VId>,
}

fn reopening_reversals(
    entries: &BTreeMap<VId, (Entry, CommitSeq)>,
    reversals: &BTreeMap<VId, VId>,
    account: VId,
) -> Result<Reopened, KernelError> {
    // The reliefs `entry` applies to legs on `account`, by target leg.
    fn reliefs(
        entries: &BTreeMap<VId, (Entry, CommitSeq)>,
        entry: &Entry,
        account: VId,
    ) -> Result<BTreeMap<(VId, u16), i128>, KernelError> {
        let mut taken: BTreeMap<(VId, u16), i128> = BTreeMap::new();
        for application in entry.proposal.legs.iter().flat_map(|leg| &leg.settles) {
            let on_account = entries
                .get(&application.target.vid)
                .and_then(|(target, _)| target.proposal.legs.get(usize::from(application.ordinal)))
                .is_some_and(|leg| leg.account_ref == account);
            if on_account {
                let total = taken
                    .entry((application.target.vid, application.ordinal))
                    .or_default();
                *total = total
                    .checked_add(application.amount.mantissa)
                    .ok_or_else(|| KernelError::Corrupt("lot applications overflow".into()))?;
            }
        }
        Ok(taken)
    }
    let live = liveness(entries, reversals)?;
    let carries = |vid: &VId, entry: &Entry| live[vid] && entry.proposal.class.carries_open_items();
    // What is open on each lot leg now, as the lot fold counts it.
    let mut open: BTreeMap<(VId, u16), i128> = BTreeMap::new();
    for (vid, (entry, _)) in entries {
        if !carries(vid, entry) {
            continue;
        }
        for (ordinal, leg) in entry.proposal.legs.iter().enumerate() {
            if leg.account_ref == account && leg.side == Side::Debit && leg.settles.is_empty() {
                let ordinal = u16::try_from(ordinal)
                    .map_err(|_| KernelError::Corrupt("a lot entry has too many legs".into()))?;
                open.insert((*vid, ordinal), leg.amount.mantissa);
            }
        }
    }
    for (vid, (entry, _)) in entries {
        if !carries(vid, entry) {
            continue;
        }
        for (lot, taken) in reliefs(entries, entry, account)? {
            if let Some(left) = open.get_mut(&lot) {
                // Live reliefs beyond the lot are corrupt, as the fold says.
                *left = left
                    .checked_sub(taken)
                    .filter(|value| *value >= 0)
                    .ok_or_else(|| KernelError::Corrupt("lot application underflow".into()))?;
            }
        }
    }
    let mut undone = Vec::new();
    for (vid, (entry, _)) in entries {
        if live[vid] || !entry.proposal.class.carries_open_items() {
            continue;
        }
        let taken = reliefs(entries, entry, account)?;
        if taken.is_empty() {
            continue;
        }
        let mut head = *vid;
        while let Some(next) = reversals.get(&head) {
            head = *next;
        }
        let Some((_, seq)) = entries.get(&head) else {
            continue;
        };
        undone.push((*seq, head, taken));
    }
    undone.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    let mut named = Vec::new();
    for (_, head, taken) in undone {
        let fits = taken
            .iter()
            .all(|(lot, amount)| open.get(lot).is_some_and(|left| left >= amount));
        if fits {
            for (lot, amount) in taken {
                if let Some(left) = open.get_mut(&lot) {
                    *left = left
                        .checked_sub(amount)
                        .ok_or_else(|| KernelError::Corrupt("lot application underflow".into()))?;
                }
            }
            named.push(head);
        }
    }
    let held_by: BTreeSet<VId> = open
        .iter()
        .filter(|(_, left)| **left > 0)
        .map(|((vid, _), _)| *vid)
        .collect();
    Ok(Reopened {
        undo: named,
        held_by: held_by.into_iter().collect(),
    })
}

/// Preparing a disposal in a confined draft grants no right to read entries
/// (`DraftSourceAdmission`), so its refusal names neither the entry in the way
/// nor that entry's date. Of a summary it says only that the account is one:
/// whether lots are open on it, and which entries keep them, come from
/// entries too.
fn without_later_entry(refusal: Refusal, effective: DateDay) -> Refusal {
    let summary = refusal
        .location()
        .iter()
        .find(|(key, _)| *key == SUMMARY)
        .map(|(_, account)| account.clone());
    if let Some(account) = summary {
        let said = match &account {
            crate::refusal::Locus::Object { code, .. } => format!("account {code}"),
            _ => "the lot account".to_string(),
        };
        return Refusal::new(
            refusal.code,
            refusal.exit,
            format!("{said} became a summary account and takes no new disposal"),
            refusal.cite,
            "ask someone who may read this book to prepare the disposal; the refusal then names what keeps lots open on it, if anything does",
        )
        .at("account", account);
    }
    let names = |name: &str| refusal.location().iter().any(|(key, _)| *key == name);
    if !names(LATER_ENTRY) {
        return refusal;
    }
    let on = effective.render();
    Refusal::new(
        refusal.code,
        refusal.exit,
        format!(
            "this disposal is dated {on}, before an effect already recorded on the same lots"
        ),
        refusal.cite,
        "ask someone who may read this book to prepare the disposal; the refusal then names the entry in the way",
    )
    .at("effective_date", on)
}

#[derive(Default)]
struct AcquisitionPartition {
    quantities: Vec<(u16, UnitId, i128)>,
    costs: Vec<(u16, i128)>,
}

/// Each reversal suffix is evaluated once. A long reversal ancestry must
/// not turn one complete journal selection into quadratic lot-fold work.
fn liveness(
    entries: &BTreeMap<VId, (Entry, CommitSeq)>,
    reversals: &BTreeMap<VId, VId>,
) -> Result<BTreeMap<VId, bool>, KernelError> {
    let mut live = BTreeMap::new();
    for vid in entries.keys() {
        let mut path = Vec::new();
        let mut seen = BTreeSet::new();
        let mut current = *vid;
        let mut value = loop {
            if let Some(value) = live.get(&current) {
                break *value;
            }
            if !seen.insert(current) {
                return Err(KernelError::Corrupt("cyclic lot reversal lineage".into()));
            }
            match reversals.get(&current) {
                Some(next) => {
                    path.push(current);
                    current = *next;
                }
                None => {
                    live.insert(current, true);
                    break true;
                }
            }
        };
        for ancestor in path.into_iter().rev() {
            value = !value;
            live.insert(ancestor, value);
        }
    }
    Ok(live)
}

/// One fixed-prefix selection, followed by a literal application fold. The
/// complete Entry creation history is authenticated by `derive` before success.
/// The full-prefix guard protects arrivals and migration activation as well as
/// the point-witnessed layers chosen for relief.
fn read_lots<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    basis: &LotDisposalBasis,
    base: UnitId,
    effective: DateDay,
) -> Outcome<LotHistory> {
    let (entries, reversals) = lot_entries(db, cx, book, basis.known_at)?;
    let history = match fold_lots(&entries, &reversals, basis, base, effective)? {
        Ok(history) => history,
        Err(refusal) => return Ok(Err(refusal)),
    };
    // Native application mirrors serialize competing reliefs, but never
    // supply the cost calculation. Refuse a drifted mirror rather than
    // carrying its corruption into another otherwise balanced posting.
    for lot in &history.candidates {
        cx.query()
            .checkpoint()
            .map_err(WriteTxnError::Interrupted)?;
        let vid = VId(lot.entry_id);
        let (entry, _) = entries
            .get(&vid)
            .ok_or_else(|| KernelError::Corrupt("lot lost its source entry".into()))?;
        for (ordinal, open) in [
            (lot.qty_ordinal, lot.open_quantity),
            (lot.cost_ordinal, lot.open_cost),
        ] {
            let original = entry
                .proposal
                .legs
                .get(usize::from(ordinal))
                .ok_or_else(|| KernelError::Corrupt("lot lost its source leg".into()))?;
            let expected = original
                .amount
                .mantissa
                .checked_sub(open)
                .ok_or_else(|| KernelError::Corrupt("lot application underflow".into()))?;
            let row = db
                .vertex_at(crate::rows::leg_vid(vid, ordinal), basis.known_at)?
                .ok_or_else(|| KernelError::Corrupt("lot source mirror is absent".into()))?;
            if crate::rows::applied(&row)? != Some(expected) {
                return Err(KernelError::Corrupt(
                    "lot application mirror differs from immutable application history".into(),
                ));
            }
        }
    }
    Ok(Ok(history))
}

/// Every visible trunk entry of this book at `known_at` that can carry an
/// open item or undo one, and each reversed entry's reversal.
type LotEntries = (BTreeMap<VId, (Entry, CommitSeq)>, BTreeMap<VId, VId>);

fn lot_entries<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    known_at: CommitSeq,
) -> Result<LotEntries, KernelError> {
    let mut entries = BTreeMap::new();
    let mut reversals = BTreeMap::new();
    let mut runs = BTreeMap::new();
    for row in crate::op_witness::vertices_at(db, known_at)? {
        cx.query()
            .checkpoint()
            .map_err(WriteTxnError::Interrupted)?;
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let Some((entry, seq)) = crate::post::read_entry_at(db, row.vid, known_at)? else {
            continue;
        };
        if entry.proposal.book_id != book.book_id
            || entry.proposal.branch_id != Id128::TRUNK
            || !crate::migration::visible_at(db, &entry, known_at, &mut runs)?
        {
            continue;
        }
        if entry.proposal.class == EntryClass::REVERSAL {
            for link in &entry.proposal.supersession {
                if link.kind == SupersessionKind::Reverses
                    && reversals.insert(link.target.vid, row.vid).is_some()
                {
                    return Err(KernelError::Corrupt(
                        "a lot application has multiple reversal successors".into(),
                    ));
                }
            }
        }
        // Retain controls only when they contribute lineage. Monetary
        // entries on unrelated accounts can still apply to a corrupt target;
        // the application fold checks the target's account and unit.
        if entry.proposal.class.carries_open_items() || entry.proposal.class == EntryClass::REVERSAL
        {
            entries.insert(row.vid, (entry, seq));
        }
    }
    Ok((entries, reversals))
}

fn fold_lots(
    entries: &BTreeMap<VId, (Entry, CommitSeq)>,
    reversals: &BTreeMap<VId, VId>,
    basis: &LotDisposalBasis,
    base: UnitId,
    effective: DateDay,
) -> Outcome<LotHistory> {
    let live = liveness(entries, reversals)?;
    // The disposal draws on the goods on hand on its own date. The latest
    // effect that changes them afterwards is the one to name: a disposal
    // dated no earlier than that one passes every other.
    let mut latest: Option<LaterEffect> = None;
    // An entry and its undo that are both dated later never touched the goods
    // of that date. An undo of something that stood then did.
    for (target, undo) in reversals {
        let (Some((undone, _)), Some((undoing, _))) = (entries.get(target), entries.get(undo))
        else {
            continue;
        };
        if undone.proposal.effective_date <= effective
            && undoing.proposal.effective_date > effective
            && !live[target]
            && undone.proposal.legs.iter().any(|leg| {
                leg.account_ref == basis.account && leg.dimension_set == basis.dimensions
            })
        {
            latest = latest.max(Some(LaterEffect {
                day: undoing.proposal.effective_date,
                entry: *undo,
                undid: Some(*target),
            }));
        }
    }
    let mut applied: BTreeMap<(VId, u16), i128> = BTreeMap::new();
    for (vid, (entry, _)) in entries {
        if !entry.proposal.class.carries_open_items() || !live[vid] {
            continue;
        }
        for leg in &entry.proposal.legs {
            for application in &leg.settles {
                let Some((target, _)) = entries.get(&application.target.vid) else {
                    return Err(KernelError::Corrupt(
                        "a live application has no visible target".into(),
                    ));
                };
                let Some(target_leg) = target.proposal.legs.get(usize::from(application.ordinal))
                else {
                    return Err(KernelError::Corrupt(
                        "a live application has no target leg".into(),
                    ));
                };
                if target_leg.account_ref != basis.account {
                    continue;
                }
                if !live[&application.target.vid]
                    || target.entry_digest != application.target.entry_digest
                    || leg.account_ref != basis.account
                    || target_leg.amount.unit != application.amount.unit
                    || leg.amount.unit != application.amount.unit
                    || target_leg.dimension_set != leg.dimension_set
                    || target_leg.side == leg.side
                    || application.amount.mantissa <= 0
                {
                    return Err(KernelError::Corrupt(
                        "invalid lot application identity, unit, account, dimensions or side"
                            .into(),
                    ));
                }
                // A later relief of goods that were on hand on that date was
                // costed without this disposal. One that took only goods
                // acquired later is independent of it under every lot law.
                if target_leg.dimension_set == basis.dimensions
                    && entry.proposal.effective_date > effective
                    && target.proposal.effective_date <= effective
                {
                    latest = latest.max(Some(LaterEffect {
                        day: entry.proposal.effective_date,
                        entry: *vid,
                        undid: None,
                    }));
                }
                let total = applied
                    .entry((application.target.vid, application.ordinal))
                    .or_default();
                *total = total
                    .checked_add(application.amount.mantissa)
                    .ok_or_else(|| KernelError::Corrupt("lot applications overflow".into()))?;
            }
        }
    }
    if let Some(later) = latest {
        return Ok(Err(later.blocks(effective)));
    }
    let mut candidates = Vec::new();
    let mut digests = BTreeMap::new();
    for (vid, (entry, recorded)) in entries {
        if !live[vid] || !entry.proposal.class.carries_open_items() {
            continue;
        }
        let account_legs: Vec<_> = entry
            .proposal
            .legs
            .iter()
            .enumerate()
            .filter(|(_, leg)| leg.account_ref == basis.account)
            .collect();
        let mut partitions: BTreeMap<&[(u32, VId)], AcquisitionPartition> = BTreeMap::new();
        for (ordinal, leg) in account_legs {
            if leg.base_amount.is_some() || entry.proposal.base_totals.is_some() {
                return Ok(Err(invalid(
                    "this lot profile cannot pool foreign-valued historical layers",
                )));
            }
            if !leg.settles.is_empty() {
                let outgoing = leg.settles.iter().try_fold(0_i128, |sum, application| {
                    sum.checked_add(application.amount.mantissa)
                });
                if leg.side != Side::Credit || outgoing != Some(leg.amount.mantissa) {
                    return Ok(Err(invalid(
                        "historical lot applications must fully relieve credit legs; mixed acquisition/application legs are unsupported",
                    )));
                }
                continue;
            }
            if leg.side != Side::Debit {
                return Ok(Err(invalid(
                    "an unallocated historical credit prevents deriving the account's complete open lots",
                )));
            }
            let ordinal = u16::try_from(ordinal)
                .map_err(|_| KernelError::Corrupt("lot ordinal overflow".into()))?;
            let open = leg
                .amount
                .mantissa
                .checked_sub(*applied.get(&(*vid, ordinal)).unwrap_or(&0))
                .filter(|value| *value >= 0)
                .ok_or_else(|| {
                    KernelError::Corrupt("lot applications exceed acquisition".into())
                })?;
            let partition = partitions.entry(&leg.dimension_set).or_default();
            if leg.amount.unit == base {
                partition.costs.push((ordinal, open));
            } else {
                partition.quantities.push((ordinal, leg.amount.unit, open));
            }
        }
        for (dimensions, partition) in partitions {
            if partition.quantities.len() != partition.costs.len() {
                return Ok(Err(invalid(
                    "historical acquisition does not pair each quantity leg with one base-cost leg in the same complete dimension set",
                )));
            }
            // Goods acquired later were not there to take. Their entries still
            // pass the shape checks above, as the whole history must.
            if dimensions != basis.dimensions.as_slice()
                || entry.proposal.effective_date > effective
            {
                continue;
            }
            for ((qty_ordinal, unit, open_quantity), (cost_ordinal, open_cost)) in
                partition.quantities.into_iter().zip(partition.costs)
            {
                if unit != basis.quantity.unit || (open_quantity == 0 && open_cost == 0) {
                    continue;
                }
                candidates.push(LotCandidate {
                    entry_id: vid.0,
                    qty_ordinal,
                    cost_ordinal,
                    effective_day: entry.proposal.effective_date.0,
                    recorded_seq: recorded.0,
                    open_quantity,
                    open_cost,
                });
                digests.insert(*vid, entry.entry_digest);
            }
        }
    }
    Ok(Ok(LotHistory {
        candidates,
        digests,
        sources: entries
            .iter()
            .filter(|(_, (entry, _))| {
                entry
                    .proposal
                    .legs
                    .iter()
                    .any(|leg| leg.account_ref == basis.account)
            })
            .map(|(vid, (entry, seq))| (entry.entry_ref(*vid), *seq))
            .collect(),
    }))
}
