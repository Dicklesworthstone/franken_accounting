//! Journal-derived functional carrying values for foreign open items (§5.7).
//!
//! The bounded application law is RemainingCarryingValue with HalfEven:
//! a partial application relieves `open_base * native / open_native`, and
//! the final application relieves the entire remaining base amount. Each
//! applying conversion leg names exactly one target and applies its entire
//! native amount; its immutable `base_amount` is the recorded relief.
//! SettlementSpotCarrying instead records a current Settlement quote that
//! must reproduce the exact relief of its applied portion, separately from
//! an unapplied remainder. Reversals restore the recorded relief, including zero.
//!
//! Allocated revaluations retain every item's original-cost and valuation
//! components. Settlement relieves both under explicit laws; legacy aggregate
//! adjustments never acquire an inferred allocation.

mod allocated;
pub(crate) mod differences;
mod draft_sources;
mod history;
mod reversal;
pub(crate) use allocated::ReleaseIndex as AllocatedReleaseIndex;
pub(crate) use allocated::basis as allocated_basis;
pub(crate) use allocated::covers_valuation_account;
pub(crate) use allocated::{has_allocated_basis, verify_allocated_fx_structure};
pub use differences::{
    FxSettlementDifference, FxSettlementWithDifferencesRequest,
    admit_draft_settlement_requests_with_differences, prepare_fx_settlement_group_with_differences,
    prepare_fx_settlement_group_with_differences_in_draft, prepare_fx_settlement_with_differences,
    prepare_fx_settlement_with_differences_in_draft,
};
pub(crate) use draft_sources::{fresh_source_shape, validate_recorded_post};
pub use history::CarryingPopulationWork;
pub(crate) use history::cached_liveness as reversal_liveness;
pub(crate) use history::{CarryingHistory, CarryingIndex};

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_model::entry::FX_REVALUATION_EXTENSION;
use fa_model::symbols::{label, property};
use fa_model::{
    EntryClass, EntryPayload, EntryRef, FxRevaluationBasis, Id128, LegPayload, Oid, Settlement,
    SupersessionKind, entry_vid,
};
use fa_money::rate::{ArithmeticBudget, BudgetLimits};
use fa_money::{Amount, Rate, RoundingLaw, Side};
use fa_policy::Capability;
use fa_time::DateDay;
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::evidence::{DocumentRecord, Storage, document_vid};
use crate::fx::{FxLawId, FxRateDocument, FxRatePurpose, RATE_DOCUMENT_KIND};
use crate::genesis::BookContext;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::ScalarReads as _;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarryingOpenItem {
    pub target: EntryRef,
    pub ordinal: u16,
    pub account: VId,
    pub side: Side,
    pub dimensions: Vec<(u32, VId)>,
    pub effective_date: DateDay,
    pub known_at: CommitSeq,
    pub original_native: Amount,
    pub original_base: Amount,
    pub applied_native: Amount,
    pub applied_base: Amount,
    pub open_native: Amount,
    pub open_base: Amount,
    pub historical_open_base: Amount,
    pub valuation_open_base: Amount,
    pub carrying_source_digest: [u8; 32],
    pub valuation_route: Option<crate::chart::FxRevaluationRoute>,
    pub valuation_routes_entry: Option<VId>,
    pub valuation_routes_digest: Option<[u8; 32]>,
    /// Latest contributing application or undo date; a new application
    /// must not precede it and thereby change historical relief ordering.
    pub latest_effective_date: DateDay,
    /// The entry that last changed the item's carrying components, or `None`
    /// while it stands as recorded. An item revaluation is undone exactly only
    /// while it is still this entry for every item it valued (fa-pen1).
    pub latest_effect: Option<VId>,
}

/// An item's valuation before an item revaluation changed it, which that
/// revaluation's exact Reversal restores (fa-pen1).
#[derive(Clone, Copy)]
struct PriorValuation {
    valuation: Amount,
    route: Option<crate::chart::FxRevaluationRoute>,
    routes_entry: Option<VId>,
    routes_digest: Option<[u8; 32]>,
    latest_effective_date: DateDay,
    latest_effect: Option<VId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxSettlementRequest {
    pub target: EntryRef,
    pub target_ordinal: u16,
    pub amount: Amount,
    pub settlement_amount: Amount,
    pub settlement_account: VId,
    pub conversion_account: VId,
    pub realized_fx_account: VId,
    pub rate_document: Oid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedFxSettlement {
    carrying: CarryingOpenItem,
    base_relief: Amount,
    proposal: EntryPayload,
}

/// One item's journal-derived explanation inside a complete group proposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxSettlementItem {
    pub carrying: CarryingOpenItem,
    pub base_relief: Amount,
    pub leg_range: core::ops::Range<usize>,
}

/// Independent foreign applications recorded as one ordinary accounting entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedFxSettlementGroup {
    items: Vec<FxSettlementItem>,
    proposal: EntryPayload,
    audit_work: CarryingAuditWork,
    population_work: CarryingPopulationWork,
}

impl PreparedFxSettlementGroup {
    pub fn items(&self) -> &[FxSettlementItem] {
        &self.items
    }
    pub fn proposal(&self) -> &EntryPayload {
        &self.proposal
    }
    pub fn into_proposal(self) -> EntryPayload {
        self.proposal
    }
    /// Actual whole-source audit calls and successful same-prefix reuses.
    pub fn audit_work(&self) -> CarryingAuditWork {
        self.audit_work
    }
    /// Work selecting the compound operation's carrying population. One
    /// complete fixed-prefix index serves every item; historical source
    /// audits remain separately counted by [`Self::audit_work`].
    pub fn population_work(&self) -> CarryingPopulationWork {
        self.population_work
    }
}

/// Work performed by the source-history verifier within one compound operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CarryingAuditWork {
    pub source_history_audits: usize,
    pub successful_reuses: usize,
}

/// A successful audit covers all allocated items on one source, independently
/// of which item triggered it. Keep only successes, within one immutable read
/// operation and one exact book/prefix. This is deliberately not a cached item
/// result: each target must first pass its own original carrying checks.
/// The accompanying observation belongs only to this compound operation and
/// exact prefix; it never escapes to another database or a later invocation.
#[derive(Default)]
struct SuccessfulHistoryAudits {
    coordinate: Option<(Id128, CommitSeq)>,
    sources: BTreeSet<VId>,
    entry_prefix_verified: bool,
    work: CarryingAuditWork,
    history: Option<CarryingHistory>,
    population_work: CarryingPopulationWork,
}

impl SuccessfulHistoryAudits {
    fn select(&mut self, book: Id128, at: CommitSeq) {
        if self.coordinate != Some((book, at)) {
            // A retry can return to the prefix preceding first publication.
            // Neither observations nor successful audits cross coordinates.
            if let Some(history) = self.history.take() {
                self.population_work.accumulate(history.work());
            }
            self.sources.clear();
            self.entry_prefix_verified = false;
            self.coordinate = Some((book, at));
        }
    }

    fn population_work(&self) -> CarryingPopulationWork {
        let mut work = self.population_work;
        if let Some(history) = &self.history {
            work.accumulate(history.work());
        }
        work
    }

    #[allow(clippy::too_many_arguments)]
    fn read_item<V: Vfs + Clone>(
        &mut self,
        db: &Database<V>,
        cx: &PurposeContexts,
        book: &BookContext,
        target: EntryRef,
        ordinal: u16,
        at: CommitSeq,
    ) -> Outcome<CarryingOpenItem> {
        self.select(book.book_id, at);
        if self.history.is_none() {
            // Preserve the literal reader's early target refusals before any
            // whole-prefix observation. Later targets reuse the same payloads,
            // but still repeat every digest, ordinal and valuation check.
            if let Err(refusal) = carrying_target_at(db, cx, book, target, ordinal, at, None)? {
                return Ok(Err(refusal));
            }
            self.population_work.entries_decoded += 1;
            self.history = match CarryingHistory::read_at(db, cx, book, at) {
                Ok(history) => Some(history),
                Err(error @ KernelError::Txn(fgdb::WriteTxnError::Interrupted(_))) => {
                    return Err(error);
                }
                // Index construction can discover several malformed rows in
                // a different order. The original native scan remains the
                // authority for the exact first error on a damaged prefix.
                Err(_) => return open_item_carrying_inner(db, cx, book, target, ordinal, at),
            };
        }
        open_item_carrying_observed(db, cx, book, target, ordinal, at, self.history.as_ref())
    }

    fn verify(
        &mut self,
        cx: &PurposeContexts,
        book: Id128,
        at: CommitSeq,
        source: VId,
        audit: impl FnOnce() -> Outcome<()>,
    ) -> Outcome<()> {
        self.select(book, at);
        if self.sources.contains(&source) {
            cx.query()
                .checkpoint()
                .map_err(fgdb::WriteTxnError::Interrupted)?;
            self.work.successful_reuses += 1;
            return Ok(Ok(()));
        }
        self.work.source_history_audits += 1;
        let result = audit()?;
        if result.is_ok() {
            self.sources.insert(source);
        }
        Ok(result)
    }

    /// Authenticate the selected native Entry history before the complete
    /// operation succeeds. A group finishes its ordered target checks first,
    /// so this additional integrity check cannot obscure an earlier refusal.
    /// Only a successful proof is reused, at this exact immutable coordinate.
    fn verify_prefix(
        &mut self,
        cx: &PurposeContexts,
        book: Id128,
        at: CommitSeq,
        verify: impl FnOnce() -> Result<(), KernelError>,
    ) -> Result<(), KernelError> {
        self.select(book, at);
        cx.query()
            .checkpoint()
            .map_err(fgdb::WriteTxnError::Interrupted)?;
        if !self.entry_prefix_verified {
            verify()?;
            self.entry_prefix_verified = true;
        }
        Ok(())
    }

    fn verify_entry_prefix<V: Vfs + Clone>(
        &mut self,
        db: &Database<V>,
        cx: &PurposeContexts,
        book: &BookContext,
        at: CommitSeq,
    ) -> Result<(), KernelError> {
        self.verify_prefix(cx, book.book_id, at, || {
            crate::entry_history::verify_entry_history(db, cx, book, Some(at)).map(|_| ())
        })
    }
}

/// Every admitted item requires at least four nonzero native legs.
pub const MAX_FX_SETTLEMENT_ITEMS: usize = fa_model::limits::MAX_LEGS_PER_ENTRY / 4;

impl PreparedFxSettlement {
    pub fn carrying(&self) -> &CarryingOpenItem {
        &self.carrying
    }
    pub fn base_relief(&self) -> Amount {
        self.base_relief
    }
    pub fn historical_base_relief(&self) -> Amount {
        self.proposal.legs[0].base_amount.expect("prepared relief")
    }
    pub fn proposal(&self) -> &EntryPayload {
        &self.proposal
    }
    pub fn into_proposal(self) -> EntryPayload {
        self.proposal
    }
}

fn invalid(detail: impl core::fmt::Display) -> Refusal {
    Refusal::new(
        code::SETTLE_SHAPE,
        exit::REFUSAL,
        detail.to_string(),
        "plan §5.7 (RemainingCarryingValue, HalfEven; immutable recorded base relief)",
        "prepare one foreign open-item application from retained history and its Settlement rate document; use a separate fully applied leg for each target",
    )
}

/// An application larger than its item, refused with the open amount (§5.7).
fn beyond_open(book: &BookContext, request: &FxSettlementRequest, open: Amount) -> Refusal {
    let open = book.shown(open.unit, open.mantissa);
    Refusal {
        fix: format!("apply at most {open}; money beyond this item is an entry of its own"),
        ..invalid(format!(
            "{} is applied to entry {:032x} leg {}, but only {open} is open",
            book.shown(request.amount.unit, request.amount.mantissa),
            request.target.vid.0,
            request.target_ordinal,
        ))
    }
    .at("entry", format!("{:032x}", request.target.vid.0))
    .at("ordinal", u64::from(request.target_ordinal))
    .at("open", open)
}

pub(crate) fn unsupported_batch() -> Refusal {
    Refusal::new(
        code::CLASS_NOT_IMPLEMENTED,
        exit::REFUSAL,
        "this compound operation cannot combine source-bound foreign settlements",
        "plan §5.10 (complete aggregate carrying-value dependency)",
        "use distinct existing FX targets with independent, nonapplying Original companions outside their source and valuation accounts; companion applications, reversals and adjustments, paired replacement, and case promotion require separate publication",
    )
}

/// Whether planning or posting `proposal` observes the history of the foreign
/// item it settles or moves. The kernel then admits a read as well as a post.
pub(crate) fn reads_item_history(proposal: &EntryPayload) -> bool {
    is_source_bound(proposal) || is_carrying_transfer(proposal)
}

/// Whether the kernel posts `proposal` only for a caller that also reads the
/// whole book: it is computed from the history of foreign items, lots or
/// assets, or takes back an entry that was.
pub fn needs_book_read(proposal: &EntryPayload) -> bool {
    reads_item_history(proposal)
        || (proposal.class == EntryClass::REVERSAL && has_allocated_basis(proposal))
        || crate::revaluation::is_source_bound(proposal)
        || crate::revaluation::is_item_reversal(proposal)
        || crate::disposal::has_basis(proposal)
        || crate::asset_cost::has_lifecycle_extension(proposal)
}

pub(crate) fn is_source_bound(proposal: &EntryPayload) -> bool {
    proposal.class != EntryClass::REVERSAL
        && proposal.base_totals.as_ref().is_some_and(|totals| {
            matches!(
                FxLawId::from_oid(&totals.fx_law_oid),
                Some(
                    FxLawId::SettlementCarryingBasis
                        | FxLawId::SettlementAllocatedCarrying
                        | FxLawId::SettlementSpotCarrying
                )
            )
        })
}

/// A prospective exact reversal of a foreign application. This identifies
/// the retained law only; the native reversal path must still authenticate
/// its complete ancestry, exact side swap and current application capacity.
pub(crate) fn is_application_reversal(proposal: &EntryPayload) -> bool {
    proposal.class == EntryClass::REVERSAL
        && !crate::revaluation::is_source_bound(proposal)
        && !crate::disposal::has_basis(proposal)
        && !crate::asset_cost::has_basis(proposal)
        && !proposal.extensions.iter().any(|(tag, _)| {
            *tag == fa_model::entry::PRIOR_PERIOD_ADJUSTMENT_EXTENSION
                || *tag == fa_model::entry::YEAR_END_CLOSE_EXTENSION
        })
        && proposal.base_totals.as_ref().is_some_and(|totals| {
            matches!(
                FxLawId::from_oid(&totals.fx_law_oid),
                Some(
                    FxLawId::SettlementCarryingBasis
                        | FxLawId::SettlementAllocatedCarrying
                        | FxLawId::SettlementSpotCarrying
                )
            ) && proposal
                .legs
                .iter()
                .any(|leg| leg.amount.unit.0 != totals.unit_id)
        })
}

/// Exact law arithmetic, in base minor units. The final remainder is never
/// re-rounded; a partial amount may legitimately relieve zero base units.
pub fn remaining_carrying_relief(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    open_native: Amount,
    open_base: Amount,
    application: Amount,
) -> Result<Amount, Refusal> {
    if application.unit != open_native.unit
        || open_native.mantissa <= 0
        || open_base.mantissa < 0
        || application.mantissa <= 0
        || application.mantissa > open_native.mantissa
    {
        return Err(invalid(
            "application must be positive and no greater than the remaining native amount",
        ));
    }
    if application == open_native {
        return Ok(open_base);
    }
    let numerator = u128::try_from(application.mantissa).map_err(invalid)?;
    let denominator = u128::try_from(open_native.mantissa).map_err(invalid)?;
    let rate = Rate::new(budget, numerator, denominator).map_err(invalid)?;
    open_base
        .mul_rate(budget, &rate, RoundingLaw::HalfEven)
        .map_err(invalid)
}

pub(crate) fn live(vid: VId, reversals: &BTreeMap<VId, VId>) -> Result<bool, KernelError> {
    let mut current = vid;
    let mut result = true;
    let mut seen = BTreeSet::new();
    while let Some(next) = reversals.get(&current) {
        if !seen.insert(current) {
            return Err(KernelError::Corrupt(
                "cyclic application reversal lineage".into(),
            ));
        }
        result = !result;
        current = *next;
    }
    Ok(result)
}

/// Read one historical foreign open item. Callers enforce read capability
/// and complete-history availability first. The kernel invokes this only
/// after current read/post admission or typed owned-draft source admission,
/// and protects the fold with the complete-prefix publication guard. Draft
/// source facades return only derived effects, never this source observation.
/// Every successful result authenticates native Entry creation and immutable
/// rows through the selected prefix, including unrelated or retired entries.
pub fn open_item_carrying_at<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    target: EntryRef,
    ordinal: u16,
    at: CommitSeq,
) -> Outcome<CarryingOpenItem> {
    open_item_carrying_with_audits(db, cx, book, target, ordinal, at, None)
}

fn open_item_carrying_with_audits<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    target: EntryRef,
    ordinal: u16,
    at: CommitSeq,
    mut audits: Option<&mut SuccessfulHistoryAudits>,
) -> Outcome<CarryingOpenItem> {
    cx.query().with_restriction(|| {
        // Shared callers authenticate the complete selected Entry prefix at
        // their successful operation boundary, after all ordered target and
        // source checks. A singleton has no later boundary to perform it.
        let shared = audits.is_some();
        let result = match audits.as_deref_mut() {
            Some(audits) => audits.read_item(db, cx, book, target, ordinal, at)?,
            None => open_item_carrying_inner(db, cx, book, target, ordinal, at)?,
        };
        if let Ok(item) = &result
            && item.valuation_route.is_some()
        {
            let audit = || crate::revaluation::verify_item_history(db, cx, book, item.account, at);
            let verified = match audits {
                Some(audits) => audits.verify(cx, book.book_id, at, item.account, audit)?,
                None => audit()?,
            };
            if let Err(refusal) = verified {
                return Ok(Err(refusal));
            }
        }
        if result.is_ok() && !shared {
            crate::entry_history::verify_entry_history(db, cx, book, Some(at))?;
        }
        Ok(result)
    })
}

pub(crate) fn open_item_carrying_inner<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    target: EntryRef,
    ordinal: u16,
    at: CommitSeq,
) -> Outcome<CarryingOpenItem> {
    open_item_carrying_observed(db, cx, book, target, ordinal, at, None)
}

struct CarryingTarget<'a> {
    original: Cow<'a, fa_model::Entry>,
    recorded: CommitSeq,
    spec: Cow<'a, crate::genesis::BookSpec>,
    original_base: Amount,
}

/// Target identity and shape checks precede all complete-history work in both
/// readers. A target outside the index is still point-read: another book or
/// branch must retain the literal reader's handle refusal, not become absent.
fn carrying_target_at<'a, V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    target: EntryRef,
    ordinal: u16,
    at: CommitSeq,
    history: Option<&'a CarryingHistory>,
) -> Outcome<CarryingTarget<'a>> {
    let query = cx.query();
    query
        .checkpoint()
        .map_err(fgdb::WriteTxnError::Interrupted)?;
    if at > db.frontier()? {
        return Ok(Err(invalid(
            "carrying-value prefix is beyond the retained frontier",
        )));
    }
    if history.is_some_and(|history| history.at != at || history.spec.book_id != book.book_id) {
        return Err(KernelError::Corrupt(
            "carrying observation belongs to another book or prefix".into(),
        ));
    }
    let (original, recorded) = match history.and_then(|history| history.original(target.vid)) {
        Some((original, recorded)) => (Cow::Borrowed(original), recorded),
        None => {
            let Some((original, recorded)) = crate::post::read_entry_at(db, target.vid, at)? else {
                return Ok(Err(invalid(
                    "the foreign open item does not exist at this prefix",
                )));
            };
            (Cow::Owned(original), recorded)
        }
    };
    if original.entry_digest != target.entry_digest
        || original.proposal.book_id != book.book_id
        || original.proposal.branch_id != Id128::TRUNK
        || !original.proposal.class.carries_open_items()
    {
        return Ok(Err(invalid(
            "the target handle does not name this book's retained posted item",
        )));
    }
    let Some(leg) = original.proposal.legs.get(usize::from(ordinal)) else {
        return Ok(Err(invalid("target ordinal is outside the original entry")));
    };
    let spec = match history {
        Some(history) => Cow::Borrowed(&history.spec),
        None => Cow::Owned(crate::fx::book_spec_at(db, book, at)?),
    };
    let Some(original_base) = leg.base_amount else {
        return Ok(Err(invalid(
            "the original foreign item has no retained base valuation",
        )));
    };
    if leg.amount.unit == spec.base_unit
        || original_base.unit != spec.base_unit
        || leg.amount.mantissa <= 0
        || original_base.mantissa < 0
        || !leg.settles.is_empty()
        || original.proposal.base_totals.as_ref().is_none_or(|totals| {
            !matches!(
                FxLawId::from_oid(&totals.fx_law_oid),
                Some(FxLawId::SpotClose | FxLawId::PeriodAverage | FxLawId::CarryingTransfer)
            )
        })
    {
        return Ok(Err(invalid(
            "carrying-value relief requires a foreign item valued by SpotClose, PeriodAverage, or CarryingTransfer, with no outgoing applications",
        )));
    }
    if is_carrying_transfer(&original.proposal) {
        let Some(basis) = carrying_transfer_basis(&original.proposal)? else {
            return Ok(Err(invalid(
                "CarryingTransfer open-item source is missing its fa:fx-carrying-transfer:v1 basis",
            )));
        };
        if ordinal != 1
            || basis.moved_native != leg.amount.mantissa
            || basis.moved_historical_base != original_base.mantissa
        {
            return Ok(Err(invalid(
                "CarryingTransfer only establishes a destination open item on leg ordinal 1 matching moved_native and moved_historical_base",
            )));
        }
    }
    Ok(Ok(CarryingTarget {
        original,
        recorded,
        spec,
        original_base,
    }))
}

pub(crate) fn is_carrying_transfer(proposal: &EntryPayload) -> bool {
    proposal.class == EntryClass::RECLASSIFICATION
        && proposal
            .base_totals
            .as_ref()
            .is_some_and(|bt| bt.fx_law_oid == FxLawId::CarryingTransfer.oid())
        && proposal
            .extensions
            .iter()
            .any(|(tag, _)| *tag == fa_model::entry::FX_CARRYING_TRANSFER_EXTENSION)
}

pub(crate) fn carrying_transfer_basis(
    proposal: &EntryPayload,
) -> Result<Option<fa_model::entry::FxCarryingTransferBasis>, KernelError> {
    if !is_carrying_transfer(proposal) {
        return Ok(None);
    }
    let Some((_, raw)) = proposal
        .extensions
        .iter()
        .find(|(tag, _)| *tag == fa_model::entry::FX_CARRYING_TRANSFER_EXTENSION)
    else {
        return Ok(None);
    };
    let basis = fa_model::entry::FxCarryingTransferBasis::decode(raw)
        .map_err(|error| KernelError::Corrupt(error.to_string()))?;
    Ok(Some(basis))
}

/// Verify that a `CarryingTransfer` entry touching any valuation account in
/// `valuation_accounts` carries exact, source/destination-bound valuation
/// transfer legs (legs 2 & 3) matching its `FxCarryingTransferBasis`.
pub(crate) fn carrying_transfer_valuation_shape(
    proposal: &EntryPayload,
    base_unit: fa_money::UnitId,
    source_account: VId,
    valuation_accounts: &BTreeSet<VId>,
) -> Result<(), Refusal> {
    let basis = match carrying_transfer_basis(proposal) {
        Ok(Some(b)) => b,
        _ => {
            return Err(invalid(
                "CarryingTransfer touching a valuation account lacks a valid basis extension",
            ));
        }
    };
    if basis.moved_valuation_base == 0 {
        if proposal
            .legs
            .iter()
            .any(|l| valuation_accounts.contains(&l.account_ref))
        {
            return Err(invalid(
                "zero-valuation CarryingTransfer must not post to a valuation account",
            ));
        }
        return Ok(());
    }
    if proposal.legs.len() != 4 {
        return Err(invalid(
            "non-zero valuation CarryingTransfer must carry exactly 4 legs (2 foreign + 2 valuation)",
        ));
    }
    let Some(val_mag) = basis.moved_valuation_base.checked_abs() else {
        return Err(invalid("CarryingTransfer valuation magnitude overflow"));
    };
    let (Some(src_val), Some(dst_val)) = (
        basis.source_valuation_account,
        basis.destination_valuation_account,
    ) else {
        return Err(invalid(
            "non-zero valuation CarryingTransfer requires both source and destination valuation accounts",
        ));
    };
    let est_side = if basis.moved_valuation_base > 0 {
        proposal.legs[1].side
    } else {
        proposal.legs[1].side.flipped()
    };
    let expected_amt = Amount::new(base_unit, val_mag);
    let rel = &proposal.legs[2];
    let est = &proposal.legs[3];
    if rel.account_ref != src_val
        || rel.side != est_side.flipped()
        || rel.amount != expected_amt
        || rel.base_amount != Some(expected_amt)
        || rel.dimension_set != proposal.legs[0].dimension_set
        || est.account_ref != dst_val
        || est.side != est_side
        || est.amount != expected_amt
        || est.base_amount != Some(expected_amt)
        || est.dimension_set != proposal.legs[1].dimension_set
    {
        return Err(invalid(
            "CarryingTransfer valuation legs disagree with basis valuation accounts, sides, amounts, or dimensions",
        ));
    }
    if valuation_accounts.contains(&src_val) && proposal.legs[0].account_ref != source_account {
        return Err(invalid(
            "CarryingTransfer source valuation leg does not match the source foreign account",
        ));
    }
    if valuation_accounts.contains(&dst_val) && proposal.legs[1].account_ref != source_account {
        return Err(invalid(
            "CarryingTransfer destination valuation leg does not match the destination foreign account",
        ));
    }
    Ok(())
}

/// Whether `entry` is a `CarryingTransfer` or an exact `Reversal` chain rooted
/// at one (used by revaluation observation when inspecting valuation-account legs).
pub(crate) fn is_carrying_transfer_or_reversal<V: Vfs + Clone>(
    db: &Database<V>,
    at: CommitSeq,
    entry: &fa_model::Entry,
) -> Result<bool, KernelError> {
    if is_carrying_transfer(&entry.proposal) {
        return Ok(true);
    }
    if entry.proposal.class != EntryClass::REVERSAL {
        return Ok(false);
    }
    let mut cur = entry.clone();
    let mut seen = BTreeSet::new();
    while cur.proposal.class == EntryClass::REVERSAL {
        let [link] = cur.proposal.supersession.as_slice() else {
            return Ok(false);
        };
        if link.kind != SupersessionKind::Reverses || !seen.insert(link.target.vid) {
            return Ok(false);
        }
        let Some((parent, _)) = crate::post::read_entry_at(db, link.target.vid, at)? else {
            return Ok(false);
        };
        if parent.entry_digest != link.target.entry_digest {
            return Ok(false);
        }
        if is_carrying_transfer(&parent.proposal) {
            return Ok(true);
        }
        cur = parent;
    }
    Ok(false)
}

/// The same monetary fold with an optional shared, fixed-prefix observation.
/// The literal single-item reader remains the comparison path: only candidate
/// selection and already authenticated metadata differ in the population path.
pub(crate) fn open_item_carrying_observed<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    target: EntryRef,
    ordinal: u16,
    at: CommitSeq,
    history: Option<&CarryingHistory>,
) -> Outcome<CarryingOpenItem> {
    let CarryingTarget {
        original,
        recorded,
        spec,
        original_base,
    } = match carrying_target_at(db, cx, book, target, ordinal, at, history)? {
        Ok(target) => target,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let leg = &original.proposal.legs[usize::from(ordinal)];
    let query = cx.query();
    let mut entries = Vec::new();
    let mut reversals = BTreeMap::new();
    if history.is_none() {
        for row in crate::op_witness::vertices_at(db, at)? {
            query
                .checkpoint()
                .map_err(fgdb::WriteTxnError::Interrupted)?;
            if !row.labels.contains(&label::ENTRY) {
                continue;
            }
            let Some((entry, seq)) = crate::post::read_entry_at(db, row.vid, at)? else {
                continue;
            };
            if entry.proposal.book_id != book.book_id || entry.proposal.branch_id != Id128::TRUNK {
                continue;
            }
            if entry.proposal.class == EntryClass::REVERSAL {
                for link in &entry.proposal.supersession {
                    if link.kind == SupersessionKind::Reverses
                        && reversals.insert(link.target.vid, row.vid).is_some()
                    {
                        return Err(KernelError::Corrupt(
                            "an application has duplicate reversal successors".into(),
                        ));
                    }
                }
            }
            entries.push((seq, row.vid, entry));
        }
    }
    let target_is_live = match history {
        Some(history) => history.is_live(cx, target.vid)?,
        None => live(target.vid, &reversals)?,
    };
    if !target_is_live {
        return Ok(Err(invalid("the target open item is reversed")));
    }
    // A valuation contra account carries an aggregate adjustment, not a
    // per-item allocation. Refuse instead of assigning it to this invoice.
    if let Some(history) = history {
        if let Err(refusal) = history.check_source(db, cx, book, leg.account_ref, recorded)? {
            return Ok(Err(refusal));
        }
    } else {
        let chart = crate::chart::read_at(db, book, at)?;
        let valuation_accounts: BTreeSet<_> = chart
            .fx_revaluation_routes()
            .iter()
            .filter_map(|routes| {
                routes
                    .routes
                    .get(&leg.account_ref)
                    .map(|route| route.valuation_account)
            })
            .collect();
        for (seq, vid, entry) in &entries {
            if *seq < recorded
                || !live(*vid, &reversals)?
                || entry.proposal.class == EntryClass::REVERSAL
            {
                continue;
            }
            let adjustment = entry
                .proposal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == FX_REVALUATION_EXTENSION)
                .map(|(_, raw)| FxRevaluationBasis::decode(raw))
                .transpose()
                .map_err(|error| KernelError::Corrupt(error.to_string()))?;
            if has_allocated_basis(&entry.proposal) {
                if let Err(refusal) = allocated::retained_shape(&entry.proposal) {
                    return Ok(Err(refusal));
                }
                for routes in chart.fx_revaluation_routes() {
                    if let Some(route) = routes.routes.get(&leg.account_ref)
                        && let Err(refusal) = allocated::covers_valuation_account(
                            &entry.proposal,
                            leg.account_ref,
                            route,
                        )
                    {
                        return Ok(Err(refusal));
                    }
                }
                continue;
            }
            if is_carrying_transfer(&entry.proposal) {
                if let Err(refusal) = carrying_transfer_valuation_shape(
                    &entry.proposal,
                    spec.base_unit,
                    leg.account_ref,
                    &valuation_accounts,
                ) {
                    return Ok(Err(refusal));
                }
                continue;
            }
            if adjustment.as_ref().is_some_and(|basis| {
                basis.source_account == leg.account_ref && basis.item_allocation.is_some()
            }) {
                continue;
            }
            let source_adjustment =
                adjustment.is_some_and(|basis| basis.source_account == leg.account_ref);
            if source_adjustment
                || entry
                    .proposal
                    .legs
                    .iter()
                    .any(|other| valuation_accounts.contains(&other.account_ref))
            {
                return Ok(Err(invalid(
                    "the source account has valuation adjustments without a registered per-item relief allocation; its carrying basis cannot be inferred",
                )));
            }
        }
    }
    entries.sort_by_key(|(seq, vid, _)| (*seq, *vid));
    let mut open_native = leg.amount;
    let mut historical_open_base = original_base;
    let mut valuation_open_base = Amount::new(original_base.unit, 0);
    let mut valuation_route = None;
    let mut valuation_routes_entry = None;
    let mut valuation_routes_digest = None;
    if let Some(orig_basis) = carrying_transfer_basis(&original.proposal)?
        && orig_basis.moved_valuation_base != 0
    {
        valuation_open_base = Amount::new(original_base.unit, orig_basis.moved_valuation_base);
        let dst_routes = match history {
            Some(history) => {
                history.routes_at(db, book, original.proposal.effective_date, recorded)?
            }
            None => crate::chart::fx_revaluation_routes_at(
                db,
                book,
                original.proposal.effective_date,
                recorded,
            )?
            .map(std::rc::Rc::new),
        };
        let Some(dst_routes) = dst_routes else {
            return Ok(Err(invalid(
                "CarryingTransfer item with non-zero valuation has no retained destination FX revaluation route",
            )));
        };
        let Some(dst_route) = dst_routes.routes.get(&leg.account_ref).copied() else {
            return Ok(Err(invalid(
                "CarryingTransfer destination account lacks its retained FX revaluation route",
            )));
        };
        if orig_basis.destination_valuation_account != Some(dst_route.valuation_account) {
            return Ok(Err(invalid(
                "CarryingTransfer destination valuation account disagrees with retained FX revaluation route",
            )));
        }
        valuation_route = Some(dst_route);
        valuation_routes_entry = Some(dst_routes.control_entry);
        valuation_routes_digest = Some(dst_routes.digest);
    }
    let mut open_base = historical_open_base
        .checked_add(valuation_open_base)
        .map_err(|error| KernelError::Corrupt(error.to_string()))?;
    let mut source_hash = fgdb_crypto::Hasher::new();
    source_hash.update(b"fa:allocated-carrying-source:v1");
    source_hash.update(&target.vid.0.to_le_bytes());
    source_hash.update(&target.entry_digest);
    source_hash.update(&ordinal.to_le_bytes());
    let mut latest_effective_date = original.proposal.effective_date;
    let mut latest_effect = None;
    let mut revalued: BTreeMap<VId, PriorValuation> = BTreeMap::new();
    let mut effects: BTreeMap<VId, (i128, i128, i128)> = BTreeMap::new();
    let mut previous_effect_seq = None;
    let mut previous_effect_is_undo = false;
    let current = asupersync::Cx::current().ok_or_else(|| {
        KernelError::Corrupt("carrying-value arithmetic requires the caller context".into())
    })?;
    let stripped = current.restrict::<asupersync::cx::cap::None>();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);
    let indices: Box<dyn Iterator<Item = usize>> = match history {
        Some(history) => {
            let entity = crate::revaluation::item_entity(&spec, leg)
                .map_err(|error| KernelError::Corrupt(error.message))?;
            Box::new(
                history
                    .events((target.vid, ordinal), leg.account_ref, entity, recorded)
                    .into_iter(),
            )
        }
        None => Box::new(0..entries.len()),
    };
    for index in indices {
        let (seq, vid, entry) = match history {
            Some(history) => history.event(index),
            None => &entries[index],
        };
        let (seq, vid) = (*seq, *vid);
        query
            .checkpoint()
            .map_err(fgdb::WriteTxnError::Interrupted)?;
        let mut effect = (0i128, 0i128, 0i128);
        if seq < recorded {
            continue;
        }
        let adjustment = match history {
            Some(history) => history.adjustment(index).map(Cow::Borrowed),
            None => entry
                .proposal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == FX_REVALUATION_EXTENSION)
                .map(|(_, raw)| {
                    FxRevaluationBasis::decode(raw)
                        .map(Cow::Owned)
                        .map_err(|error| KernelError::Corrupt(error.to_string()))
                })
                .transpose()?,
        };
        if let Some(basis) = adjustment
            && basis.source_account == leg.account_ref
            && crate::revaluation::item_entity(&spec, leg)
                .map_err(|error| KernelError::Corrupt(error.message))?
                == basis.entity
            && let Some(allocation) = &basis.item_allocation
        {
            let item = match history {
                Some(history) => history.allocation_item(index, (target.vid, ordinal)),
                None => allocation
                    .items
                    .iter()
                    .find(|item| item.target.vid == target.vid && item.ordinal == ordinal),
            };
            if let Some(item) = item {
                if item.target != target
                    || item.open_native != open_native
                    || item.historical_base != historical_open_base
                    || item.prior_valuation != valuation_open_base
                    || basis.closing_date < latest_effective_date
                {
                    return Ok(Err(invalid(
                        "retained item allocation does not reproduce the item's preceding carrying components",
                    )));
                }
                let route = match history {
                    Some(history) => match history.route(db, book, index)? {
                        Ok(route) => route,
                        Err(refusal) => return Ok(Err(refusal)),
                    },
                    None => {
                        let Some(routes) = crate::chart::fx_revaluation_routes_at(
                            db,
                            book,
                            basis.closing_date,
                            basis.observed_at,
                        )?
                        else {
                            return Ok(Err(invalid("item allocation has no retained route map")));
                        };
                        let Some(route) = routes.routes.get(&leg.account_ref).copied() else {
                            return Ok(Err(invalid("item allocation has no source route")));
                        };
                        if routes.control_entry != basis.routes_entry
                            || routes.digest != basis.routes_digest
                        {
                            return Ok(Err(invalid(
                                "item allocation route commitment differs from history",
                            )));
                        }
                        route
                    }
                };
                revalued.insert(
                    vid,
                    PriorValuation {
                        valuation: valuation_open_base,
                        route: valuation_route,
                        routes_entry: valuation_routes_entry,
                        routes_digest: valuation_routes_digest,
                        latest_effective_date,
                        latest_effect,
                    },
                );
                valuation_open_base = item
                    .target_base
                    .checked_sub(historical_open_base)
                    .map_err(|error| KernelError::Corrupt(error.to_string()))?;
                open_base = item.target_base;
                valuation_route = Some(route);
                valuation_routes_entry = Some(basis.routes_entry);
                valuation_routes_digest = Some(basis.routes_digest);
                latest_effective_date = basis.closing_date;
                latest_effect = Some(vid);
                source_hash.update(&seq.0.to_le_bytes());
                source_hash.update(&vid.0.to_le_bytes());
                source_hash.update(&entry.entry_digest);
            } else if open_native.mantissa > 0
                && original.proposal.effective_date <= basis.closing_date
            {
                return Ok(Err(invalid(
                    "the complete item allocation omits an open source item",
                )));
            }
        }
        if entry.proposal.class == EntryClass::REVERSAL {
            for link in &entry.proposal.supersession {
                // The exact undo of an item revaluation returns the item to
                // the valuation, route and latest effect it had before, as if
                // the pair were not there. Admission proved nothing followed,
                // so the floor is still the revaluation's own date. An undo on
                // that date leaves no day on which the valuation stood, and
                // the floor returns too. An undo dated later leaves the
                // valuation standing until then, so a later effect dated
                // before the undo would meet it: the floor is the undo's date.
                if link.kind == SupersessionKind::Reverses
                    && let Some(prior) = revalued.get(&link.target.vid).copied()
                {
                    if latest_effect != Some(link.target.vid) {
                        return Ok(Err(invalid(
                            "an item revaluation's reversal follows a later effect on the item",
                        )));
                    }
                    valuation_open_base = prior.valuation;
                    valuation_route = prior.route;
                    valuation_routes_entry = prior.routes_entry;
                    valuation_routes_digest = prior.routes_digest;
                    latest_effective_date = if entry.proposal.effective_date > latest_effective_date
                    {
                        entry.proposal.effective_date
                    } else {
                        prior.latest_effective_date
                    };
                    latest_effect = prior.latest_effect;
                    open_base = historical_open_base
                        .checked_add(valuation_open_base)
                        .map_err(|error| KernelError::Corrupt(error.to_string()))?;
                    source_hash.update(&seq.0.to_le_bytes());
                    source_hash.update(&vid.0.to_le_bytes());
                    source_hash.update(&entry.entry_digest);
                }
                if link.kind == SupersessionKind::Reverses
                    && let Some((native, base, valuation)) = effects.get(&link.target.vid)
                {
                    effect = (
                        native
                            .checked_neg()
                            .ok_or_else(|| KernelError::Corrupt("native undo overflow".into()))?,
                        base.checked_neg()
                            .ok_or_else(|| KernelError::Corrupt("base undo overflow".into()))?,
                        valuation.checked_neg().ok_or_else(|| {
                            KernelError::Corrupt("valuation undo overflow".into())
                        })?,
                    );
                }
            }
        } else if is_carrying_transfer(&entry.proposal) {
            let Some(basis) = carrying_transfer_basis(&entry.proposal)? else {
                return Ok(Err(invalid("CarryingTransfer lacks basis extension")));
            };
            if basis.source_entry == target && basis.source_ordinal == ordinal {
                let expected_hist = match remaining_carrying_relief(
                    &mut budget,
                    open_native,
                    historical_open_base,
                    Amount::new(open_native.unit, basis.moved_native),
                ) {
                    Ok(value) => value.mantissa,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                let expected_total = if valuation_open_base.mantissa == 0 {
                    expected_hist
                } else {
                    match remaining_carrying_relief(
                        &mut budget,
                        open_native,
                        open_base,
                        Amount::new(open_native.unit, basis.moved_native),
                    ) {
                        Ok(value) => value.mantissa,
                        Err(refusal) => return Ok(Err(refusal)),
                    }
                };
                let expected_val = expected_total.checked_sub(expected_hist).ok_or_else(|| {
                    KernelError::Corrupt("carrying transfer valuation relief underflow".into())
                })?;
                if basis.moved_historical_base != expected_hist
                    || basis.moved_valuation_base != expected_val
                    || basis.moved_base != expected_total
                {
                    return Ok(Err(invalid(
                        "retained CarryingTransfer historical/valuation split does not reproduce RemainingCarryingValue",
                    )));
                }
                effect = (
                    basis.moved_native,
                    basis.moved_historical_base,
                    basis.moved_valuation_base,
                );
            }
        } else if entry.proposal.class.carries_open_items() {
            let applications: Cow<'_, [(usize, usize)]> = match history {
                Some(history) => Cow::Borrowed(history.applications((target.vid, ordinal), index)),
                None => Cow::Owned(
                    entry
                        .proposal
                        .legs
                        .iter()
                        .enumerate()
                        .flat_map(|(leg_ordinal, applying)| {
                            applying.settles.iter().enumerate().filter_map(
                                move |(application_ordinal, application)| {
                                    (application.target.vid == target.vid
                                        && application.ordinal == ordinal)
                                        .then_some((leg_ordinal, application_ordinal))
                                },
                            )
                        })
                        .collect(),
                ),
            };
            for &(applying_ordinal, application_ordinal) in applications.iter() {
                let applying = &entry.proposal.legs[applying_ordinal];
                let application = &applying.settles[application_ordinal];
                let spot = entry.proposal.base_totals.as_ref().is_some_and(|totals| {
                    totals.fx_law_oid == FxLawId::SettlementSpotCarrying.oid()
                });
                if application.target != target
                    || applying.settles.len() != 1
                    || if spot {
                        application.amount.mantissa > applying.amount.mantissa
                    } else {
                        application.amount != applying.amount
                            || match history {
                                Some(history) => !history.settlement_ranges_valid(index),
                                None => settlement_ranges(&entry.proposal).is_err(),
                            }
                    }
                    || applying.account_ref != leg.account_ref
                    || applying.side == leg.side
                    || applying.dimension_set != leg.dimension_set
                    || !is_source_bound(&entry.proposal)
                {
                    return Ok(Err(invalid(
                        "retained application has no unambiguous single-target recorded carrying relief",
                    )));
                }
                let relief = if spot {
                    match spot_application_relief(
                        db,
                        book,
                        &entry.proposal,
                        application.amount,
                        seq,
                        &mut budget,
                    )? {
                        Ok(relief) => relief,
                        Err(refusal) => return Ok(Err(refusal)),
                    }
                } else {
                    let Some(relief) = applying.base_amount else {
                        return Ok(Err(invalid(
                            "retained application lacks recorded base relief",
                        )));
                    };
                    relief
                };
                let expected = match remaining_carrying_relief(
                    &mut budget,
                    open_native,
                    historical_open_base,
                    application.amount,
                ) {
                    Ok(value) => value,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                if relief != expected {
                    return Ok(Err(invalid(
                        "retained application base relief does not reproduce RemainingCarryingValue",
                    )));
                }
                let allocated_relief = if has_allocated_basis(&entry.proposal) {
                    let total = match remaining_carrying_relief(
                        &mut budget,
                        open_native,
                        open_base,
                        application.amount,
                    ) {
                        Ok(value) => value,
                        Err(refusal) => return Ok(Err(refusal)),
                    };
                    let expected_release = match allocated::release_basis(
                        applying_ordinal,
                        source_hash.finalize().0,
                        expected,
                        total,
                        valuation_route,
                        valuation_routes_entry,
                        valuation_routes_digest,
                    ) {
                        Ok(value) => value,
                        Err(refusal) => return Ok(Err(refusal)),
                    };
                    let checked = match history {
                        Some(history) => history.check_release(index, &expected_release),
                        None => allocated::check_release(&entry.proposal, &expected_release),
                    };
                    if let Err(refusal) = checked {
                        return Ok(Err(refusal));
                    }
                    expected_release.valuation_relief.mantissa
                } else {
                    if valuation_route.is_some() {
                        return Ok(Err(invalid(
                            "an allocated carrying item requires its explicit valuation-release law",
                        )));
                    }
                    0
                };
                effect.0 = effect
                    .0
                    .checked_add(application.amount.mantissa)
                    .ok_or_else(|| {
                        KernelError::Corrupt("native application sum overflow".into())
                    })?;
                effect.1 = effect
                    .1
                    .checked_add(relief.mantissa)
                    .ok_or_else(|| KernelError::Corrupt("base application sum overflow".into()))?;
                effect.2 = effect
                    .2
                    .checked_add(allocated_relief)
                    .ok_or_else(|| KernelError::Corrupt("valuation relief overflow".into()))?;
            }
        }
        if effect != (0, 0, 0) {
            // Exact undo effects commute: a batch may restore several
            // previously recorded applications at one publication. Fresh
            // proportional relief needs an unambiguous execution order.
            let is_recorded_undo =
                entry.proposal.class == EntryClass::REVERSAL && effect.0 < 0 && effect.1 <= 0;
            if previous_effect_seq == Some(seq) && !(previous_effect_is_undo && is_recorded_undo) {
                return Ok(Err(invalid(
                    "multiple carrying-value effects share a publication without a retained execution order",
                )));
            }
            previous_effect_seq = Some(seq);
            previous_effect_is_undo = is_recorded_undo;
            open_native.mantissa = open_native
                .mantissa
                .checked_sub(effect.0)
                .ok_or_else(|| KernelError::Corrupt("native carrying fold overflow".into()))?;
            historical_open_base.mantissa = historical_open_base
                .mantissa
                .checked_sub(effect.1)
                .ok_or_else(|| KernelError::Corrupt("base carrying fold overflow".into()))?;
            if open_native.mantissa < 0
                || open_native.mantissa > leg.amount.mantissa
                || historical_open_base.mantissa < 0
                || historical_open_base.mantissa > original_base.mantissa
            {
                return Ok(Err(invalid(
                    "retained applications or undos exceed the original native/base carrying amount",
                )));
            }
            valuation_open_base.mantissa = valuation_open_base
                .mantissa
                .checked_sub(effect.2)
                .ok_or_else(|| KernelError::Corrupt("valuation carrying fold overflow".into()))?;
            open_base = historical_open_base
                .checked_add(valuation_open_base)
                .map_err(|error| KernelError::Corrupt(error.to_string()))?;
            if open_base.mantissa < 0 || (open_native.mantissa == 0 && open_base.mantissa != 0) {
                return Ok(Err(invalid(
                    "recorded item effects leave a negative or stranded carrying balance",
                )));
            }
            latest_effective_date = latest_effective_date.max(entry.proposal.effective_date);
            latest_effect = Some(vid);
            effects.insert(vid, effect);
            source_hash.update(&seq.0.to_le_bytes());
            source_hash.update(&vid.0.to_le_bytes());
            source_hash.update(&entry.entry_digest);
        }
    }
    Ok(Ok(CarryingOpenItem {
        target,
        ordinal,
        account: leg.account_ref,
        side: leg.side,
        dimensions: leg.dimension_set.clone(),
        effective_date: original.proposal.effective_date,
        known_at: at,
        original_native: leg.amount,
        original_base,
        applied_native: leg
            .amount
            .checked_sub(open_native)
            .map_err(|e| KernelError::Corrupt(e.to_string()))?,
        applied_base: original_base
            .checked_sub(historical_open_base)
            .map_err(|e| KernelError::Corrupt(e.to_string()))?,
        open_native,
        open_base,
        historical_open_base,
        valuation_open_base,
        carrying_source_digest: source_hash.finalize().0,
        valuation_route,
        valuation_routes_entry,
        valuation_routes_digest,
        latest_effective_date,
        latest_effect,
    }))
}

/// Resolve only a named open-item source for an owned draft. The current
/// branch-confined Post capability admits metadata before the entry payload
/// is decoded. Missing and out-of-scope entries have the same result, and
/// only the canonical handle is returned, never the source's monetary facts.
pub fn draft_source_entry_ref<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    admission: &crate::draft::DraftSourceAdmission,
    vid: VId,
) -> Outcome<Option<EntryRef>> {
    draft_source_entry(db, cx, book, admission, vid)
        .map(|result| result.map(|entry| entry.map(|entry| entry.entry_ref(vid))))
}

/// Decode only one completely admitted source at a time. Keeping the entry
/// private lets the settlement preflight validate all selected ordinals with
/// one decode, while the public handle resolver reveals no monetary facts.
fn draft_source_entry<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    admission: &crate::draft::DraftSourceAdmission,
    vid: VId,
) -> Outcome<Option<fa_model::Entry>> {
    cx.query()
        .checkpoint()
        .map_err(fgdb::WriteTxnError::Interrupted)?;
    if let Err(refusal) = admission.recheck(db, book)? {
        return Ok(Err(refusal));
    }
    let capability = admission.capability();
    let current = match crate::policy::current_at(db, book, capability)? {
        Ok(current) => current,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let scope = crate::policy::account_scope(db, book, &current)?;
    let txn = db.begin(&cx.txn())?;
    if txn.vertex_has_label(db, vid, label::ENTRY)?.is_none() {
        txn.abort();
        return draft_sources::retained_source(db, cx, book, admission, vid);
    }
    let result = (|| {
        if txn.vertex_has_label(db, vid, label::ENTRY)? != Some(true)
            || !matches!(
                txn.vertex_scalar(db, vid, property::BOOK_ID)?,
                Some(CanonicalScalar::Bytes(value)) if value.as_slice() == book.book_id.0
            )
            || !matches!(
                txn.vertex_scalar(db, vid, property::CLASS)?,
                Some(CanonicalScalar::Int(tag))
                    if u16::try_from(tag).ok().is_some_and(|tag| EntryClass(tag).carries_open_items())
            )
            || !crate::policy::entry_in_scope_by_metadata(
                &txn,
                db,
                book,
                capability,
                scope.as_ref(),
                vid,
            )?
        {
            return Ok(Ok(None));
        }
        let Some(row) = txn.vertex(db, vid)? else {
            return Ok(Ok(None));
        };
        let (entry, _) = crate::post::checked_entry(db, &row)?;
        if !crate::entry_storage::mirrors_match(&row, &entry)? {
            return Err(KernelError::Corrupt(
                "an admitted draft source disagrees with its immutable entry mirrors".into(),
            ));
        }
        if entry.proposal.book_id != book.book_id
            || entry.proposal.branch_id != Id128::TRUNK
            || !entry.proposal.class.carries_open_items()
            || crate::policy::payload_reach_in_branch(
                capability,
                book,
                &entry.proposal,
                scope.as_ref(),
                fa_model::draft_branch(book.book_id, admission.name()),
            )
            .is_err()
        {
            return Ok(Ok(None));
        }
        Ok(Ok(Some(entry)))
    })();
    // This is a read-only snapshot pin, not a publication or a reservation.
    // Release it on errors as well as on success.
    txn.abort();
    result
}

fn settlement_template(
    book: &BookContext,
    capability: &Capability,
    template: &EntryPayload,
) -> Result<(), Refusal> {
    if template.book_id != book.book_id
        || template.branch_id != Id128::TRUNK
        || template.principal_ref != capability.holder()
        || !matches!(template.class, EntryClass::ORIGINAL | EntryClass::ADJUSTING)
        || !template.legs.is_empty()
        || !template.unit_totals.is_empty()
        || template.base_totals.is_some()
        || template.control.is_some()
        || template.pending.is_some()
        || !template.supersession.is_empty()
        || template.has_effect_extension()
    {
        return Err(invalid(
            "foreign settlement requires an empty Original or Adjusting template for the authorized principal",
        ));
    }
    Ok(())
}

fn settlement_requests(requests: &[FxSettlementRequest]) -> Result<(), Refusal> {
    if requests.is_empty() || requests.len() > MAX_FX_SETTLEMENT_ITEMS {
        return Err(invalid(
            "FX group is empty or exceeds the entry leg work bound",
        ));
    }
    let mut targets = BTreeSet::new();
    for request in requests {
        if !targets.insert((request.target.vid, request.target_ordinal)) {
            return Err(invalid(
                "FX group targets must be pairwise distinct existing legs",
            ));
        }
        if request.rate_document != requests[0].rate_document {
            return Err(invalid(
                "FX group requires one explicitly shared Settlement Rate document",
            ));
        }
    }
    Ok(())
}

/// Admit named settlement sources and declared effects before hydrating the
/// carrying history. Only the selected immutable target entries are point
/// read here; their balances are neither folded nor returned. The complete
/// generated proposal is admitted separately after exact relief derivation.
pub fn admit_draft_settlement_requests<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    admission: &crate::draft::DraftSourceAdmission,
    requests: &[FxSettlementRequest],
    template: &EntryPayload,
) -> Outcome<()> {
    admit_draft_settlement_requests_inner(db, cx, book, admission, requests, &[], template)
}

fn admit_draft_settlement_requests_inner<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    admission: &crate::draft::DraftSourceAdmission,
    requests: &[FxSettlementRequest],
    differences: &[Vec<FxSettlementDifference>],
    template: &EntryPayload,
) -> Outcome<()> {
    cx.query().with_restriction(|| {
        if let Err(refusal) = admission.admit_proposal(db, book, template)? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = settlement_template(book, admission.capability(), template)
            .and_then(|()| settlement_requests(requests))
            .and_then(|()| differences::validate_group_differences(requests, differences))
        {
            return Ok(Err(refusal));
        }
        let mut declared = template.clone();
        for (index, request) in requests.iter().enumerate() {
            if request.amount.mantissa <= 0 || request.settlement_amount.mantissa <= 0 {
                return Ok(Err(invalid(
                    "FX settlement requires positive declared native and cash amounts",
                )));
            }
            // These are admission inputs, not a proposed posting vector.
            // Admit every declared route using only the caller's amounts;
            // the as-yet unknown realized amount is checked after derivation.
            declared.legs.extend([
                LegPayload::simple(
                    Side::Debit,
                    request.settlement_account,
                    request.settlement_amount,
                ),
                LegPayload::simple(
                    Side::Credit,
                    request.conversion_account,
                    request.settlement_amount,
                ),
                LegPayload::simple(Side::Debit, request.conversion_account, request.amount),
                LegPayload::simple(
                    Side::Credit,
                    request.realized_fx_account,
                    request.settlement_amount,
                ),
            ]);
            if let Some(differences) = differences.get(index) {
                for difference in differences {
                    declared.legs.extend([
                        LegPayload::simple(Side::Debit, difference.account, difference.amount),
                        LegPayload::simple(
                            Side::Credit,
                            request.conversion_account,
                            difference.amount,
                        ),
                    ]);
                }
            }
        }
        if let Err(refusal) = admission.admit_proposal(db, book, &declared)? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = crate::redaction::admit_draft_source_record(
            db,
            book,
            admission.capability(),
            requests[0].rate_document,
            crate::redaction::DraftSourceKind::FxRate,
        )? {
            return Ok(Err(refusal));
        }
        let mut targets: BTreeMap<VId, Vec<&FxSettlementRequest>> = BTreeMap::new();
        for request in requests {
            targets.entry(request.target.vid).or_default().push(request);
        }
        for request in requests {
            cx.query()
                .checkpoint()
                .map_err(fgdb::WriteTxnError::Interrupted)?;
            let Some(selected) = targets.remove(&request.target.vid) else {
                continue;
            };
            // One bounded entry is decoded at a time, even when every request
            // names a different maximal-size source. Its selected ordinals share
            // its decode without retaining the complete source population.
            let original = match draft_source_entry(db, cx, book, admission, request.target.vid)? {
                Ok(Some(entry)) => entry,
                Ok(None) => {
                    return Ok(Err(invalid(
                        "the foreign open item is unavailable within this draft's source scope",
                    )));
                }
                Err(refusal) => return Ok(Err(refusal)),
            };
            for request in selected {
                if original.entry_ref(request.target.vid) != request.target {
                    return Ok(Err(invalid(
                        "the target handle does not name this book's retained posted item",
                    )));
                }
                let Some(source) = original
                    .proposal
                    .legs
                    .get(usize::from(request.target_ordinal))
                else {
                    return Ok(Err(invalid("target ordinal is outside the original entry")));
                };
                if source.amount.unit != request.amount.unit
                    || source
                        .base_amount
                        .is_none_or(|amount| amount.unit != request.settlement_amount.unit)
                    || !source.settles.is_empty()
                {
                    return Ok(Err(invalid(
                        "the selected target is not a matching foreign carrying source",
                    )));
                }
                let mut applying =
                    LegPayload::simple(source.side.flipped(), source.account_ref, request.amount);
                applying.dimension_set = source.dimension_set.clone();
                declared.legs.push(applying);
            }
        }
        admission.admit_proposal(db, book, &declared)
    })
}

/// Derive one source-bound settlement for an owned, explicitly confined draft.
/// Only admitted posting effects escape; the source's original, applied and
/// remaining balances in `PreparedFxSettlement` are not disclosed.
pub fn prepare_fx_settlement_in_draft<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    admission: &crate::draft::DraftSourceAdmission,
    request: &FxSettlementRequest,
    template: EntryPayload,
    budget: &mut ArithmeticBudget<'_, impl Sized>,
) -> Outcome<EntryPayload> {
    prepare_fx_settlement_group_in_draft(
        db,
        cx,
        book,
        admission,
        std::slice::from_ref(request),
        template,
        budget,
    )
}

/// Derive a complete disjoint group under the draft's original authority.
/// Source explanations remain internal; only the admitted proposal is returned.
/// Targets are existing trunk items or exact reviewed quoted Originals earlier
/// in this draft. One target leg cannot occur in two members; the native batch
/// proves source order and revalidates the original before deriving relief.
pub fn prepare_fx_settlement_group_in_draft<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    admission: &crate::draft::DraftSourceAdmission,
    requests: &[FxSettlementRequest],
    template: EntryPayload,
    budget: &mut ArithmeticBudget<'_, impl Sized>,
) -> Outcome<EntryPayload> {
    if let Err(refusal) =
        admit_draft_settlement_requests(db, cx, book, admission, requests, &template)?
    {
        return Ok(Err(refusal));
    }
    let prepared = match prepare_fx_settlement_group_with_admission(
        db,
        cx,
        book,
        admission.capability(),
        Some(admission),
        requests,
        &[],
        template,
        budget,
    )? {
        Ok(prepared) => prepared,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let proposal = prepared.into_proposal();
    Ok(admission
        .admit_derived_proposal(db, book, &proposal)?
        .map(|()| proposal))
}

/// Prepare from the journal and retained Rate evidence, never caller balances.
pub fn prepare_fx_settlement<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: &FxSettlementRequest,
    template: EntryPayload,
    budget: &mut ArithmeticBudget<'_, impl Sized>,
) -> Outcome<PreparedFxSettlement> {
    cx.query().with_restriction(|| {
        let mut audits = SuccessfulHistoryAudits::default();
        let prepared = match prepare_fx_settlement_inner(
            db,
            cx,
            book,
            capability,
            None,
            request,
            &[],
            template,
            budget,
            Some(&mut audits),
        )? {
            Ok(prepared) => prepared,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // A one-item preparation retains the group's refusal order: finish
        // the caller's route, amount, chronology and Rate checks before the
        // additional whole-prefix integrity proof permits a successful result.
        audits.verify_entry_prefix(db, cx, book, prepared.carrying.known_at)?;
        Ok(Ok(prepared))
    })
}

/// Compose complete single-item effects at one prefix. One retained rate and
/// disjoint targets make every relief independent; no within-entry order can
/// spend another item's remaining native or functional balance.
pub fn prepare_fx_settlement_group<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    requests: &[FxSettlementRequest],
    template: EntryPayload,
    budget: &mut ArithmeticBudget<'_, impl Sized>,
) -> Outcome<PreparedFxSettlementGroup> {
    prepare_fx_settlement_group_with_admission(
        db,
        cx,
        book,
        capability,
        None,
        requests,
        &[],
        template,
        budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_fx_settlement_group_with_admission<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    draft: Option<&crate::draft::DraftSourceAdmission>,
    requests: &[FxSettlementRequest],
    differences: &[Vec<FxSettlementDifference>],
    template: EntryPayload,
    budget: &mut ArithmeticBudget<'_, impl Sized>,
) -> Outcome<PreparedFxSettlementGroup> {
    let authorized = match draft {
        Some(admission) => admission.admit_proposal(db, book, &template)?,
        None => crate::revaluation::authorize(db, book, capability)?,
    };
    if let Err(refusal) = authorized {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = settlement_requests(requests)
        .and_then(|()| differences::validate_group_differences(requests, differences))
    {
        return Ok(Err(refusal));
    }
    let head = db.frontier()?;
    let mut proposal: Option<EntryPayload> = None;
    let mut items = Vec::with_capacity(requests.len());
    let mut audits = SuccessfulHistoryAudits::default();
    for (index, request) in requests.iter().enumerate() {
        let prepared = match cx.query().with_restriction(|| {
            prepare_fx_settlement_inner(
                db,
                cx,
                book,
                capability,
                draft,
                request,
                differences.get(index).map_or(&[], Vec::as_slice),
                template.clone(),
                budget,
                Some(&mut audits),
            )
        })? {
            Ok(prepared) => prepared,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if items.first().is_some_and(|item: &FxSettlementItem| {
            item.carrying.known_at != prepared.carrying.known_at
        }) {
            return Ok(Err(invalid(
                "FX group preparation did not retain one carrying prefix",
            )));
        }
        let start = proposal.as_ref().map_or(0, |value| value.legs.len());
        let end = start
            .checked_add(prepared.proposal.legs.len())
            .ok_or_else(|| KernelError::Corrupt("FX group leg count overflow".into()))?;
        if end > fa_model::limits::MAX_LEGS_PER_ENTRY {
            return Ok(Err(invalid(
                "FX group exceeds the complete Entry leg bound",
            )));
        }
        items.push(FxSettlementItem {
            carrying: prepared.carrying,
            base_relief: prepared.base_relief,
            leg_range: start..end,
        });
        match &mut proposal {
            None => proposal = Some(prepared.proposal),
            Some(combined) => {
                let Some(total) = &mut combined.base_totals else {
                    return Err(KernelError::Corrupt(
                        "FX component has no base totals".into(),
                    ));
                };
                let Some(next) = &prepared.proposal.base_totals else {
                    return Err(KernelError::Corrupt(
                        "FX component has no base totals".into(),
                    ));
                };
                if total.fx_law_oid != next.fx_law_oid {
                    return Ok(Err(invalid(
                        "one FX group cannot mix allocated and legacy carrying laws; use separate source-bound entries",
                    )));
                }
                let Some(debits) = total.debits.checked_add(next.debits) else {
                    return Ok(Err(invalid("FX group functional debits overflow")));
                };
                let Some(credits) = total.credits.checked_add(next.credits) else {
                    return Ok(Err(invalid("FX group functional credits overflow")));
                };
                total.debits = debits;
                total.credits = credits;
                if has_allocated_basis(combined) {
                    let mut combined_basis = match allocated::basis(combined) {
                        Ok(value) => value,
                        Err(refusal) => return Ok(Err(refusal)),
                    };
                    let Some((_, raw)) = prepared.proposal.extensions.iter().find(|(tag, _)| {
                        *tag == fa_model::entry::FX_SETTLEMENT_VALUATION_EXTENSION
                    }) else {
                        return Ok(Err(invalid(
                            "allocated FX group member lost its release basis",
                        )));
                    };
                    let mut next_basis = fa_model::FxSettlementValuationBasis::decode(raw)
                        .map_err(|error| KernelError::Corrupt(error.to_string()))?;
                    for release in &mut next_basis.items {
                        release.applying_ordinal = match usize::from(release.applying_ordinal)
                            .checked_add(start)
                            .and_then(|ordinal| u16::try_from(ordinal).ok())
                        {
                            Some(ordinal) => ordinal,
                            None => {
                                return Ok(Err(invalid(
                                    "allocated group ordinal exceeds the entry bound",
                                )));
                            }
                        };
                    }
                    combined_basis.items.extend(next_basis.items);
                    let tag = fa_model::entry::FX_SETTLEMENT_VALUATION_EXTENSION;
                    let bytes = combined_basis.canonical_bytes()?;
                    match combined
                        .extensions
                        .binary_search_by_key(&tag, |(tag, _)| *tag)
                    {
                        Ok(index) => combined.extensions[index].1 = bytes,
                        Err(index) => combined.extensions.insert(index, (tag, bytes)),
                    }
                }
                // Marker ordinals refer to the final immutable entry, including
                // any allocated release tails and unmarked legacy components.
                let mut combined_terms = combined
                    .fx_settlement_terms()
                    .map_err(|error| KernelError::Corrupt(error.to_string()))?;
                if let Some(mut next_terms) = prepared
                    .proposal
                    .fx_settlement_terms()
                    .map_err(|error| KernelError::Corrupt(error.to_string()))?
                {
                    for component in &mut next_terms.components {
                        if let Err(refusal) = differences::rebase(component, 0, start) {
                            return Ok(Err(refusal));
                        }
                    }
                    combined_terms
                        .get_or_insert_with(|| fa_model::FxSettlementTerms {
                            components: Vec::new(),
                        })
                        .components
                        .extend(next_terms.components);
                }
                combined.schema_minor = combined.schema_minor.max(prepared.proposal.schema_minor);
                combined.legs.extend(prepared.proposal.legs);
                if let Some(terms) = combined_terms
                    && let Err(error) = combined.set_fx_settlement_terms(&terms)
                {
                    return Ok(Err(invalid(error)));
                }
            }
        }
    }
    if let Err(refusal) = crate::post::check_aggregate_basis(head, db.frontier()?) {
        return Ok(Err(refusal));
    }
    let Some(mut proposal) = proposal else {
        return Err(KernelError::Corrupt(
            "nonempty FX group has no proposal".into(),
        ));
    };
    proposal.unit_totals = match EntryPayload::fold_unit_totals(&proposal.legs) {
        Ok(totals) => totals,
        Err(error) => return Ok(Err(invalid(error))),
    };
    if let Err(error) = proposal.validate() {
        return Ok(Err(invalid(error)));
    }
    let at = items
        .first()
        .ok_or_else(|| KernelError::Corrupt("nonempty FX group has no carrying item".into()))?
        .carrying
        .known_at;
    audits.verify_entry_prefix(db, cx, book, at)?;
    Ok(Ok(PreparedFxSettlementGroup {
        items,
        proposal,
        audit_work: audits.work,
        population_work: audits.population_work(),
    }))
}

/// Ordered components consume every leg exactly once. Identity deliberately
/// excludes a caller's digest so two handles cannot spend the same source.
pub(crate) fn settlement_ranges(
    proposal: &EntryPayload,
) -> Result<Vec<core::ops::Range<usize>>, Refusal> {
    settlement_ranges_counted(proposal, &mut 0)
}

fn settlement_ranges_counted(
    proposal: &EntryPayload,
    visited: &mut usize,
) -> Result<Vec<core::ops::Range<usize>>, Refusal> {
    let mut starts = Vec::new();
    let mut targets = BTreeSet::new();
    for (ordinal, leg) in proposal.legs.iter().enumerate() {
        *visited += 1;
        if leg.settles.is_empty() {
            continue;
        }
        let [application] = leg.settles.as_slice() else {
            return Err(invalid("each FX component requires exactly one target"));
        };
        if application.amount != leg.amount
            || !targets.insert((application.target.vid, application.ordinal))
        {
            return Err(invalid(
                "FX components require fully applied, pairwise distinct target legs",
            ));
        }
        starts.push(ordinal);
    }
    if starts.first() != Some(&0) {
        return Err(invalid(
            "an FX effect vector must start with its applied foreign leg",
        ));
    }
    starts.push(proposal.legs.len());
    Ok(starts.windows(2).map(|pair| pair[0]..pair[1]).collect())
}

#[allow(clippy::too_many_arguments)]
fn prepare_fx_settlement_inner<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    draft: Option<&crate::draft::DraftSourceAdmission>,
    request: &FxSettlementRequest,
    differences: &[FxSettlementDifference],
    mut template: EntryPayload,
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    audits: Option<&mut SuccessfulHistoryAudits>,
) -> Outcome<PreparedFxSettlement> {
    let authorized = match draft {
        Some(admission) => admission.admit_proposal(db, book, &template)?,
        None => crate::revaluation::authorize(db, book, capability)?,
    };
    if let Err(refusal) = authorized {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = settlement_template(book, capability, &template)
        .and_then(|()| differences::validate_request_differences(request, differences))
    {
        return Ok(Err(refusal));
    }
    let head = db.frontier()?;
    // A retry is reconstructed at the prefix preceding its first publication.
    // The normal kernel semantic-key comparison still judges all request and
    // template bytes; an altered request is never accepted as a replay.
    let id = entry_vid(
        book.book_id,
        &template.principal_ref.0.to_le_bytes(),
        &template.idempotency_key,
    );
    let at = match crate::post::read_entry_at(db, id, head)? {
        Some((prior, seq)) if is_source_bound(&prior.proposal) => CommitSeq(
            seq.0
                .checked_sub(1)
                .ok_or_else(|| KernelError::Corrupt("settlement has sequence zero".into()))?,
        ),
        _ => head,
    };
    let query = cx.query();
    let carrying = match query.with_restriction(|| {
        draft_sources::prepared_item(
            db,
            cx,
            book,
            draft,
            request.target,
            request.target_ordinal,
            at,
            audits,
        )
    })? {
        Ok(value) => value,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if BTreeSet::from([
        carrying.account,
        request.settlement_account,
        request.conversion_account,
        request.realized_fx_account,
    ])
    .len()
        != 4
    {
        return Ok(Err(invalid(
            "target, cash, conversion, and realized-FX accounts must be distinct",
        )));
    }
    if template.effective_date < carrying.latest_effective_date {
        return Ok(Err(invalid(
            "settlement date precedes the target or an already recorded application/undo",
        )));
    }
    // A refusal names the item's amounts to a reader of the whole book. A
    // confined draft learns only that its request does not fit.
    let reader = draft.is_none().then_some(book);
    if let Some(book) = reader
        && request.amount.unit == carrying.open_native.unit
        && request.amount.mantissa > carrying.open_native.mantissa
    {
        return Ok(Err(beyond_open(book, request, carrying.open_native)));
    }
    let relief = match remaining_carrying_relief(
        budget,
        carrying.open_native,
        carrying.open_base,
        request.amount,
    ) {
        Ok(value) => value,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let historical_relief = match remaining_carrying_relief(
        budget,
        carrying.open_native,
        carrying.historical_open_base,
        request.amount,
    ) {
        Ok(value) => value,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let Some(row) = db.vertex_at(document_vid(&request.rate_document), at)? else {
        return Ok(Err(invalid(
            "Settlement Rate document is absent at the preparation prefix",
        )));
    };
    if !row.labels.contains(&label::DOCUMENT) {
        return Ok(Err(invalid(
            "the rate reference is not a retained Document",
        )));
    }
    let record = DocumentRecord::decode(&crate::rows::bytes(
        &row,
        property::FA_PAYLOAD,
        "settlement Rate document",
    )?)?;
    if draft.is_some() {
        let commit = crate::rows::bytes(&row, property::FA_DIGEST, "settlement Rate commitment")?
            .try_into()
            .map_err(|_| {
                KernelError::Corrupt("settlement Rate commitment has the wrong length".into())
            })?;
        if let Err(refusal) = crate::redaction::DraftSourceKind::FxRate.admit_record(
            &record,
            book.book_id,
            request.rate_document,
            commit,
        ) {
            return Ok(Err(refusal));
        }
    }
    let Storage::Inline(raw) = record.storage else {
        return Ok(Err(invalid(
            "settlement requires complete retained inline Rate bytes",
        )));
    };
    if record.kind != RATE_DOCUMENT_KIND {
        return Ok(Err(invalid("the retained evidence is not a Rate document")));
    }
    let rate = match FxRateDocument::decode(&raw) {
        Ok(rate) => rate,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let rate_evidence = match rate.evidence_ref(book.book_id) {
        Ok(value) => value,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if rate_evidence.document_oid != request.rate_document {
        return Ok(Err(invalid(
            "retained Rate bytes do not reproduce the requested document identity",
        )));
    }
    if rate.purpose != FxRatePurpose::Settlement
        || rate.base_unit != relief.unit
        || rate.quote_unit != request.amount.unit
        || rate.rounding != RoundingLaw::HalfEven
        || rate.as_of > template.effective_date
    {
        return Ok(Err(invalid(
            "rate unit, purpose, rounding law, or effective date does not match this settlement",
        )));
    }
    let converted = match rate.to_rate(budget).and_then(|rate| {
        request
            .amount
            .convert(
                budget,
                relief.unit,
                &rate,
                RoundingLaw::HalfEven,
                &book.units,
            )
            .map_err(invalid)
    }) {
        Ok(value) => value,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let applying_side = carrying.side.flipped();
    let accounted = match differences::accounted_for(request, applying_side, differences) {
        Ok(value) => value,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if accounted != converted {
        return Ok(Err(differences::unexplained(
            reader,
            request,
            applying_side,
            accounted,
            converted,
            carrying.open_native,
        )));
    }
    template = match crate::fx::plan_realized_fx_settlement(
        budget,
        template,
        carrying.account,
        applying_side,
        request.amount,
        historical_relief,
        request.settlement_account,
        request.conversion_account,
        request.realized_fx_account,
        &rate,
        carrying.dimensions.clone(),
        &book.units,
    ) {
        Ok(proposal) => proposal,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if let Some(route) = carrying.valuation_route
        && differences.iter().any(|difference| {
            difference.account == route.valuation_account
                || difference.account == route.unrealized_account
        })
    {
        return Ok(Err(invalid(
            "FX differences cannot post to allocated valuation or unrealized-FX destinations",
        )));
    }
    if let Err(refusal) = differences::apply(&mut template, request, differences) {
        return Ok(Err(refusal));
    }
    template.legs[0].settles = vec![Settlement {
        target: request.target,
        ordinal: request.target_ordinal,
        amount: request.amount,
    }];
    if carrying.valuation_route.is_some() {
        let release = match allocated::release_basis(
            0,
            carrying.carrying_source_digest,
            historical_relief,
            relief,
            carrying.valuation_route,
            carrying.valuation_routes_entry,
            carrying.valuation_routes_digest,
        ) {
            Ok(release) => release,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = allocated::append_release(&mut template, release) {
            return Ok(Err(refusal));
        }
    }
    Ok(Ok(PreparedFxSettlement {
        carrying,
        base_relief: relief,
        proposal: template,
    }))
}

pub(crate) fn validate_post<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    proposal: &EntryPayload,
    at: CommitSeq,
) -> Outcome<()> {
    validate_post_with_sources(db, cx, book, proposal, at, draft_sources::Sources::None)
}

pub(crate) fn validate_staged_post<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    proposal: &EntryPayload,
    txn: &fgdb::WriteTxn,
    fresh_sources: bool,
) -> Outcome<()> {
    let sources = if fresh_sources {
        draft_sources::Sources::Staged(txn)
    } else {
        draft_sources::Sources::None
    };
    validate_post_with_sources(db, cx, book, proposal, txn.basis(), sources)
}

fn validate_post_with_sources<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    proposal: &EntryPayload,
    at: CommitSeq,
    sources: draft_sources::Sources<'_>,
) -> Outcome<()> {
    if !is_source_bound(proposal) {
        return Ok(Ok(()));
    }
    if proposal
        .base_totals
        .as_ref()
        .is_some_and(|totals| totals.fx_law_oid == FxLawId::SettlementSpotCarrying.oid())
    {
        return cx
            .query()
            .with_restriction(|| validate_spot_applications(db, cx, book, proposal, at));
    }
    if has_allocated_basis(proposal) {
        // Dedicated valuation leaves are never settlement consideration or
        // technical conversion accounts for another source. Validate the
        // complete proposed vector against every retained route before any
        // append, as well as checking those leaves during historical replay.
        let chart = crate::chart::read_at(db, book, at)?;
        for epoch in chart.fx_revaluation_routes() {
            for (source, route) in &epoch.routes {
                if let Err(refusal) = allocated::covers_valuation_account(proposal, *source, route)
                {
                    return Ok(Err(refusal));
                }
            }
        }
    }
    let ranges = match settlement_ranges(proposal) {
        Ok(ranges) => ranges,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let terms = match differences::bound_terms(proposal, &ranges) {
        Ok(terms) => terms,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut audits = SuccessfulHistoryAudits::default();
    for range in ranges {
        if let Err(refusal) = validate_component(
            db,
            cx,
            book,
            proposal,
            at,
            range.start,
            terms
                .as_ref()
                .and_then(|terms| terms.component(range.start)),
            &proposal.legs[range],
            &mut audits,
            sources,
        )? {
            return Ok(Err(refusal));
        }
    }
    audits.verify_entry_prefix(db, cx, book, at)?;
    Ok(Ok(()))
}

/// A partial application's immutable quote and native amount uniquely record
/// its relief, independently of any unapplied remainder on the same leg.
fn spot_application_relief<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    proposal: &EntryPayload,
    amount: Amount,
    at: CommitSeq,
    budget: &mut ArithmeticBudget<'_, impl Sized>,
) -> Outcome<Amount> {
    let Some(totals) = &proposal.base_totals else {
        return Ok(Err(invalid("spot settlement has no valuation claim")));
    };
    let mut selected = None;
    for oid in &totals.rate_doc_oids {
        let Some(row) = db.vertex_at(document_vid(oid), at)? else {
            return Ok(Err(invalid(
                "spot settlement Rate is absent at its recorded prefix",
            )));
        };
        let record = DocumentRecord::decode(&crate::rows::bytes(
            &row,
            property::FA_PAYLOAD,
            "spot settlement Rate",
        )?)?;
        if record.book_id != book.book_id || record.oid() != *oid {
            return Ok(Err(invalid(
                "spot settlement Rate belongs to another book or content identity",
            )));
        }
        let Storage::Inline(raw) = record.storage else {
            return Ok(Err(invalid(
                "spot settlement requires retained inline Rate bytes",
            )));
        };
        let rate = match FxRateDocument::decode(&raw) {
            Ok(rate) => rate,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if rate.quote_unit != amount.unit {
            continue;
        }
        let evidence = match rate.evidence_ref(book.book_id) {
            Ok(evidence) => evidence,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if selected.is_some()
            || record.kind != RATE_DOCUMENT_KIND
            || !row.labels.contains(&label::DOCUMENT)
            || rate.purpose != FxRatePurpose::Settlement
            || rate.as_of != proposal.effective_date
            || rate.base_unit.0 != totals.unit_id
            || rate.rounding != RoundingLaw::HalfEven
            || evidence.document_oid != *oid
        {
            return Ok(Err(invalid(
                "spot settlement requires one exact current Settlement quote for its unit",
            )));
        }
        let value = match rate.to_rate(budget).and_then(|rate| {
            amount
                .convert(
                    budget,
                    fa_money::UnitId(totals.unit_id),
                    &rate,
                    RoundingLaw::HalfEven,
                    &book.units,
                )
                .map_err(invalid)
        }) {
            Ok(value) => value,
            Err(refusal) => return Ok(Err(refusal)),
        };
        selected = Some(value);
    }
    Ok(selected
        .ok_or_else(|| invalid("spot settlement has no retained quote for its applying unit")))
}

fn validate_spot_applications<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    proposal: &EntryPayload,
    at: CommitSeq,
) -> Outcome<()> {
    let spec = crate::fx::book_spec_at(db, book, at)?;
    let current = asupersync::Cx::current()
        .ok_or_else(|| KernelError::Corrupt("spot settlement requires caller context".into()))?;
    let stripped = current.restrict::<asupersync::cx::cap::None>();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);
    let mut targets = BTreeSet::new();
    let mut audits = SuccessfulHistoryAudits::default();
    for leg in &proposal.legs {
        if leg.amount.unit == spec.base_unit || leg.settles.is_empty() {
            continue;
        }
        cx.query()
            .checkpoint()
            .map_err(fgdb::WriteTxnError::Interrupted)?;
        let [application] = leg.settles.as_slice() else {
            return Ok(Err(invalid(
                "each foreign spot-settlement leg names one explicit target",
            )));
        };
        if application.amount.unit != leg.amount.unit
            || application.amount.mantissa <= 0
            || application.amount.mantissa > leg.amount.mantissa
            || !book
                .units
                .get(leg.amount.unit)
                .is_some_and(|unit| matches!(unit.kind, fa_money::UnitKind::Currency { .. }))
            || !targets.insert((application.target.vid, application.ordinal))
        {
            return Ok(Err(invalid(
                "foreign spot applications require positive disjoint target allocations bounded by their complete legs",
            )));
        }
        let item = match open_item_carrying_with_audits(
            db,
            cx,
            book,
            application.target,
            application.ordinal,
            at,
            Some(&mut audits),
        )? {
            Ok(item) => item,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if item.valuation_route.is_some()
            || item.account != leg.account_ref
            || item.side == leg.side
            || item.dimensions != leg.dimension_set
            || proposal.effective_date < item.latest_effective_date
        {
            return Ok(Err(invalid(
                "spot settlement requires an unadjusted matching carrying source and nonretroactive date; use the explicit conversion/release path",
            )));
        }
        let expected = match remaining_carrying_relief(
            &mut budget,
            item.open_native,
            item.open_base,
            application.amount,
        ) {
            Ok(value) => value,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let recorded =
            match spot_application_relief(db, book, proposal, application.amount, at, &mut budget)?
            {
                Ok(value) => value,
                Err(refusal) => return Ok(Err(refusal)),
            };
        if expected != recorded {
            return Ok(Err(invalid(
                "Settlement quote disagrees with RemainingCarryingValue relief; use an explicit realized-FX conversion route",
            )));
        }
    }
    if targets.is_empty() {
        return Ok(Err(invalid(
            "SettlementSpotCarrying requires at least one foreign application",
        )));
    }
    audits.verify_entry_prefix(db, cx, book, at)?;
    Ok(Ok(()))
}

pub(crate) fn unsupported_reversal_compound() -> Refusal {
    Refusal::new(
        code::CLASS_NOT_IMPLEMENTED,
        exit::REFUSAL,
        "foreign application reversal chains require their own publication",
        "plan §5.7–5.10 (exact recorded relief and complete carrying dependency)",
        "post this reversal separately, review and commit its single-entry plan, or plan it alone in a dedicated draft; compound reversal chains require an explicit staged carrying-value law",
    )
}

/// Judge the signed effect of an authenticated application ancestor against
/// today's complete carrying state. The posting transaction has already
/// checked native target liveness, capacity and every reversal ancestor.
pub(crate) fn validate_application_reversal<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    original: (&EntryPayload, CommitSeq),
    effective_date: DateDay,
    undo: bool,
    at: CommitSeq,
) -> Outcome<()> {
    let (original, recorded_at) = original;
    cx.query().with_restriction(|| {
        if recorded_at.0 == 0 || recorded_at > at || !is_source_bound(original) {
            return Ok(Err(invalid(
                "application reversal requires its retained source-bound ancestor",
            )));
        }
        let Some(totals) = &original.base_totals else {
            return Ok(Err(invalid("application ancestor has no functional valuation")));
        };
        let spot = match FxLawId::from_oid(&totals.fx_law_oid) {
            Some(FxLawId::SettlementCarryingBasis | FxLawId::SettlementAllocatedCarrying) => false,
            Some(FxLawId::SettlementSpotCarrying) => true,
            _ => return Ok(Err(invalid("unsupported application reversal valuation law"))),
        };
        let releases = if has_allocated_basis(original) {
            if let Err(refusal) = allocated::retained_shape(original) {
                return Ok(Err(refusal));
            }
            let basis = match allocated::basis(original) {
                Ok(basis) => basis,
                Err(refusal) => return Ok(Err(refusal)),
            };
            Some(
                basis
                    .items
                    .into_iter()
                    .map(|release| (release.applying_ordinal, release))
                    .collect::<BTreeMap<_, _>>(),
            )
        } else {
            None
        };
        let spec = crate::fx::book_spec_at(db, book, at)?;
        let current = asupersync::Cx::current().ok_or_else(|| {
            KernelError::Corrupt("application reversal requires the caller context".into())
        })?;
        let stripped = current.restrict::<asupersync::cx::cap::None>();
        let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);
        let mut audits = SuccessfulHistoryAudits::default();
        let mut targets = BTreeSet::new();
        for (ordinal, leg) in original.legs.iter().enumerate() {
            if leg.amount.unit == spec.base_unit || leg.settles.is_empty() {
                continue;
            }
            cx.query().checkpoint().map_err(fgdb::WriteTxnError::Interrupted)?;
            let [application] = leg.settles.as_slice() else {
                return Ok(Err(invalid("a foreign application ancestor must name one target per applying leg")));
            };
            if !book.units.get(leg.amount.unit).is_some_and(|unit| {
                matches!(unit.kind, fa_money::UnitKind::Currency { .. })
            }) || application.amount.unit != leg.amount.unit
                || application.amount.mantissa <= 0
                || application.amount.mantissa > leg.amount.mantissa
                || (!spot && application.amount != leg.amount)
                || !targets.insert((application.target.vid, application.ordinal))
            {
                return Ok(Err(invalid("foreign application ancestry requires positive disjoint recorded allocations")));
            }
            let item = match open_item_carrying_with_audits(
                db, cx, book, application.target, application.ordinal, at, Some(&mut audits),
            )? {
                Ok(item) => item,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if item.account != leg.account_ref || item.side == leg.side
                || item.dimensions != leg.dimension_set
                || item.original_native.unit != application.amount.unit
                || effective_date < item.latest_effective_date
            {
                return Ok(Err(invalid("application reversal requires its original matching target and a date at or after every current item effect")));
            }
            // A spot leg can contain an unapplied remainder. Its full base
            // amount is not the relief: use the original immutable quote,
            // original date and applied amount at the original publication.
            let relief = if spot {
                match spot_application_relief(
                    db, book, original, application.amount, recorded_at, &mut budget,
                )? {
                    Ok(relief) => relief,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            } else {
                let Some(relief) = leg.base_amount else {
                    return Ok(Err(invalid("application ancestor lacks its recorded historical relief")));
                };
                relief
            };
            if relief.unit != item.original_base.unit || relief.mantissa < 0 {
                return Ok(Err(invalid("recorded application relief has another unit or a negative amount")));
            }
            let state = reversal::Components {
                native: item.open_native.mantissa,
                historical: item.historical_open_base.mantissa,
                valuation: item.valuation_open_base.mantissa,
            };
            let projection = if let Some(releases) = &releases {
                let ordinal = u16::try_from(ordinal)
                    .map_err(|_| KernelError::Corrupt("application ordinal exceeds u16".into()))?;
                let Some(release) = releases.get(&ordinal) else {
                    return Ok(Err(invalid("allocated application ancestry omits its recorded release")));
                };
                // The source audit above reconstructs the release at its
                // original publication, including its original route epoch.
                // A later additive route map may have a different identity,
                // but these dedicated destinations cannot be reassigned.
                if release.historical_relief != relief
                    || release.valuation_relief.unit != item.original_base.unit
                    || release.total_relief.unit != item.original_base.unit
                    || item.valuation_route
                        != Some(crate::chart::FxRevaluationRoute {
                            valuation_account: release.valuation_account,
                            unrealized_account: release.unrealized_account,
                        })
                {
                    return Ok(Err(invalid("allocated application ancestry differs from its authenticated relief or dedicated route")));
                }
                reversal::project_recorded(
                    state,
                    item.original_native.mantissa,
                    item.original_base.mantissa,
                    reversal::Components {
                        native: application.amount.mantissa,
                        historical: relief.mantissa,
                        valuation: release.valuation_relief.mantissa,
                    },
                    undo,
                )
            } else {
                reversal::project(
                    state,
                    item.original_native.mantissa,
                    item.original_base.mantissa,
                    application.amount.mantissa,
                    relief.mantissa,
                    undo,
                )
            };
            if projection.is_err() {
                return Ok(Err(invalid("exact recorded application relief would exceed current native or historical capacity, overflow, or strand a carrying component")));
            }
        }
        if targets.is_empty() {
            return Ok(Err(invalid("application reversal has no retained foreign application")));
        }
        if releases.as_ref().is_some_and(|releases| releases.len() != targets.len()) {
            return Ok(Err(invalid("allocated application ancestry does not cover exactly its foreign applications")));
        }
        audits.verify_entry_prefix(db, cx, book, at)?;
        Ok(Ok(()))
    })
}

/// Exact application undo restores its recorded split, without repricing the
/// old receipt after a later revaluation. Reversing an original source while
/// its contra component remains would orphan that component and is refused.
pub(crate) fn validate_reversal<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    target: EntryRef,
    original: &EntryPayload,
    reversal: &EntryPayload,
    at: CommitSeq,
) -> Outcome<()> {
    cx.query().with_restriction(|| {
        if crate::revaluation::is_item_reversal(reversal) {
            return item_revaluation_undo(db, cx, book, target, original, reversal, at);
        }
        // The posting transaction resolves application ancestry and its sign
        // before validating a reversal of a reversal. A reversal's cleared
        // settles cannot stand in for the original application declaration.
        if original.class == EntryClass::REVERSAL {
            return Ok(Ok(()));
        }
        let mut audits = SuccessfulHistoryAudits::default();
        if has_allocated_basis(original) {
            let releases = match allocated::basis(original) { Ok(value) => value, Err(refusal) => return Ok(Err(refusal)) };
            for release in releases.items {
                let Some(leg) = original.legs.get(usize::from(release.applying_ordinal)) else { return Ok(Err(invalid("allocated undo has no original applying leg"))); };
                let [application] = leg.settles.as_slice() else { return Ok(Err(invalid("allocated undo has no unique recorded application"))); };
                let item = match open_item_carrying_with_audits(db, cx, book, application.target, application.ordinal, at, Some(&mut audits))? { Ok(item) => item, Err(refusal) => return Ok(Err(refusal)) };
                let native = item.open_native.checked_add(application.amount).map_err(|error| KernelError::Corrupt(error.to_string()))?;
                let historical = item.historical_open_base.checked_add(release.historical_relief).map_err(|error| KernelError::Corrupt(error.to_string()))?;
                let valuation = item.valuation_open_base.checked_add(release.valuation_relief).map_err(|error| KernelError::Corrupt(error.to_string()))?;
                let total = historical.checked_add(valuation).map_err(|error| KernelError::Corrupt(error.to_string()))?;
                if native.mantissa > item.original_native.mantissa || historical.mantissa > item.original_base.mantissa
                    || total.mantissa < 0 || reversal.effective_date < item.latest_effective_date
                {
                    return Ok(Err(invalid("exact allocated-settlement undo would exceed original capacity, produce negative carrying, or precede a later item effect")));
                }
            }
            audits.verify_entry_prefix(db, cx, book, at)?;
            return Ok(Ok(()));
        }
        if original.base_totals.as_ref().is_none_or(|total| {
            !matches!(FxLawId::from_oid(&total.fx_law_oid), Some(FxLawId::SpotClose | FxLawId::PeriodAverage))
        }) { return Ok(Ok(())); }
        let mut allocated_ordinals = BTreeSet::new();
        for row in crate::op_witness::vertices_at(db, at)? {
            cx.query().checkpoint().map_err(fgdb::WriteTxnError::Interrupted)?;
            if !row.labels.contains(&label::ENTRY) { continue; }
            let Some((entry, _)) = crate::post::read_entry_at(db, row.vid, at)? else { continue; };
            let Some((_, raw)) = entry.proposal.extensions.iter().find(|(tag, _)| *tag == FX_REVALUATION_EXTENSION) else { continue; };
            let basis = FxRevaluationBasis::decode(raw).map_err(|error| KernelError::Corrupt(error.to_string()))?;
            if let Some(allocation) = basis.item_allocation {
                for item in allocation.items { if item.target == target { allocated_ordinals.insert(item.ordinal); } }
            }
        }
        for ordinal in allocated_ordinals {
            let item = match open_item_carrying_with_audits(db, cx, book, target, ordinal, at, Some(&mut audits))? { Ok(item) => item, Err(refusal) => return Ok(Err(refusal)) };
            if item.valuation_open_base.mantissa != 0 {
                return Ok(Err(invalid("the original item retains allocated valuation; correct its valuation through a new allocated revaluation before reversing the original")));
            }
            if reversal.effective_date < item.latest_effective_date {
                let floor = item.latest_effective_date.render();
                let mut refusal = invalid(format!(
                    "item {:032x}:{ordinal} has an effect dated {floor}, after this reversal's {}",
                    target.vid.0,
                    reversal.effective_date.render()
                ));
                refusal.fix = format!("date the reversal on or after {floor}");
                return Ok(Err(refusal
                    .at("entry", format!("{:032x}", target.vid.0))
                    .or_field_change("effective", vec![floor])));
            }
        }
        audits.verify_entry_prefix(db, cx, book, at)?;
        Ok(Ok(()))
    })
}

/// The exact Reversal of a PeriodEndItemRevaluation (fa-pen1). It restores
/// each item's preceding valuation, so every item it valued must still stand
/// where the revaluation left it: a later effect was computed from it.
fn item_revaluation_undo<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    target: EntryRef,
    original: &EntryPayload,
    reversal: &EntryPayload,
    at: CommitSeq,
) -> Outcome<()> {
    if original.class == EntryClass::REVERSAL {
        return Ok(Err(item_undo_refusal(
            format!(
                "entry {:032x} already undoes an item revaluation; an undo is not reversed again",
                target.vid.0
            ),
            "value the items again at a later period end with `fa fx revalue --period <later-period> --account <source-account> --rate D:<closing-rate-oid> --key <key> --allocate-open-items --yes`, which sets every open item from the journal".to_string(),
        )
        .at("entry", format!("{:032x}", target.vid.0))));
    }
    let Some(basis) = original
        .extensions
        .iter()
        .find(|(tag, _)| *tag == FX_REVALUATION_EXTENSION)
        .map(|(_, raw)| FxRevaluationBasis::decode(raw))
        .transpose()
        .map_err(|error| KernelError::Corrupt(error.to_string()))?
    else {
        return Err(KernelError::Corrupt(
            "an item revaluation has no retained source basis".into(),
        ));
    };
    let Some(allocation) = &basis.item_allocation else {
        return Err(KernelError::Corrupt(
            "an item revaluation has no retained item allocation".into(),
        ));
    };
    // The fix names the revaluation's own account and the period the next
    // one must follow; the closing rate, the key and the later period are
    // the operator's to choose. The chart is read only for a refusal.
    let revalue = || -> Result<String, KernelError> {
        let chart = crate::chart::read_at(db, book, at)?;
        let account = chart
            .accounts()
            .get(&basis.source_account)
            .map_or_else(|| "<source-account>".to_string(), |row| row.code.clone());
        Ok(format!(
            "value the items again at a period end after {} with `fa fx revalue --period <later-period> --account {account} --rate D:<closing-rate-oid> --key <key> --allocate-open-items --yes`, which sets every open item from the journal",
            basis.period
        ))
    };
    if reversal.effective_date < basis.closing_date {
        return Ok(Err(item_undo_refusal(
            format!(
                "the reversal is dated {} but revaluation {:032x} values the items at {}",
                reversal.effective_date.render(),
                target.vid.0,
                basis.closing_date.render()
            ),
            format!(
                "date the reversal on or after {}, for example `fa reverse {:032x} --reason DataEntryError`, which takes the revaluation's date",
                basis.closing_date.render(),
                target.vid.0
            ),
        )
        .at("entry", format!("{:032x}", target.vid.0))
        .or_field_change("effective", vec![basis.closing_date.render()])));
    }
    // An item the revaluation left unchanged may have had its source reversed
    // since: that reversal is a later effect on the item as well.
    let mut reversals = BTreeMap::new();
    for row in crate::op_witness::vertices_at(db, at)? {
        cx.query()
            .checkpoint()
            .map_err(fgdb::WriteTxnError::Interrupted)?;
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let Some((entry, _)) = crate::post::read_entry_at(db, row.vid, at)? else {
            continue;
        };
        if entry.proposal.book_id != book.book_id
            || entry.proposal.branch_id != Id128::TRUNK
            || entry.proposal.class != EntryClass::REVERSAL
        {
            continue;
        }
        for link in &entry.proposal.supersession {
            if link.kind == SupersessionKind::Reverses {
                reversals.insert(link.target.vid, row.vid);
            }
        }
    }
    let mut audits = SuccessfulHistoryAudits::default();
    for item in &allocation.items {
        if !live(item.target.vid, &reversals)? {
            let mut later = item.target.vid;
            while let Some(next) = reversals.get(&later) {
                later = *next;
            }
            return Ok(Err(item_undo_refusal(
                format!(
                    "revaluation {:032x} valued item {:032x}:{}, whose entry {:032x} has since reversed",
                    target.vid.0, item.target.vid.0, item.ordinal, later.0
                ),
                format!("keep revaluation {:032x} and {}", target.vid.0, revalue()?),
            )
            .at("entry", format!("{:032x}", target.vid.0))
            .at("later_entry", format!("{:032x}", later.0))));
        }
        let carrying = match open_item_carrying_with_audits(
            db,
            cx,
            book,
            item.target,
            item.ordinal,
            at,
            Some(&mut audits),
        )? {
            Ok(carrying) => carrying,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if carrying.latest_effect == Some(target.vid) {
            continue;
        }
        let Some(later) = carrying.latest_effect else {
            return Err(KernelError::Corrupt(
                "an item revaluation is absent from the history of an item it values".into(),
            ));
        };
        // Only a later item revaluation is undone back to this one: its own
        // exact Reversal restores this revaluation as the latest effect. An
        // application and its undo both stay effects on the item.
        let later_revaluation =
            crate::post::read_entry_at(db, later, at)?.is_some_and(|(entry, _)| {
                entry.proposal.class == EntryClass::REVALUATION
                    && entry
                        .proposal
                        .extensions
                        .iter()
                        .any(|(tag, _)| *tag == FX_REVALUATION_EXTENSION)
            });
        let fix = if later_revaluation {
            format!(
                "reverse the later revaluation first with `fa reverse {:032x} --reason DataEntryError`, then this one; or keep both and {}",
                later.0,
                revalue()?
            )
        } else {
            format!("keep revaluation {:032x} and {}", target.vid.0, revalue()?)
        };
        return Ok(Err(item_undo_refusal(
            format!(
                "revaluation {:032x} is no longer the latest effect on item {:032x}:{}; entry {:032x} changed it later",
                target.vid.0, item.target.vid.0, item.ordinal, later.0
            ),
            fix,
        )
        .at("entry", format!("{:032x}", target.vid.0))
        .at("later_entry", format!("{:032x}", later.0))));
    }
    audits.verify_entry_prefix(db, cx, book, at)?;
    Ok(Ok(()))
}

fn item_undo_refusal(detail: String, fix: String) -> Refusal {
    Refusal::new(
        code::ITEM_REVALUATION_UNDO,
        exit::REFUSAL,
        detail,
        "plan §5.2, §6.4 (an exact Reversal restores each item's preceding valuation; fa-pen1)",
        fix,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_component<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    proposal: &EntryPayload,
    at: CommitSeq,
    applying_ordinal: usize,
    terms: Option<&fa_model::FxSettlementComponent>,
    legs: &[fa_model::LegPayload],
    audits: &mut SuccessfulHistoryAudits,
    sources: draft_sources::Sources<'_>,
) -> Outcome<()> {
    let applying: Vec<_> = legs.iter().filter(|leg| !leg.settles.is_empty()).collect();
    let [leg] = applying.as_slice() else {
        return Ok(Err(invalid(
            "source-bound FX settlement requires exactly one explicitly applied foreign leg",
        )));
    };
    let [application] = leg.settles.as_slice() else {
        return Ok(Err(invalid(
            "an FX applying leg must name exactly one target",
        )));
    };
    if application.amount != leg.amount {
        return Ok(Err(invalid(
            "the foreign applying leg must be fully allocated to its explicit target",
        )));
    }
    cx.query().with_restriction(|| {
        let carrying = match draft_sources::validated_item(
            db, cx, book, application.target, application.ordinal, at, Some(audits), sources,
        )? {
            Ok(value) => value,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if leg.account_ref != carrying.account
            || leg.side == carrying.side
            || leg.dimension_set != carrying.dimensions
            || proposal.effective_date < carrying.latest_effective_date
        {
            return Ok(Err(invalid(
                "application account, side, dimensions, or chronology does not match the retained open item",
            )));
        }
        let current = asupersync::Cx::current().ok_or_else(|| {
            KernelError::Corrupt("settlement validation requires caller context".into())
        })?;
        let stripped = current.restrict::<asupersync::cx::cap::None>();
        let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);
        let expected = match remaining_carrying_relief(
            &mut budget, carrying.open_native, carrying.historical_open_base, application.amount,
        ) {
            Ok(value) => value,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if leg.base_amount != Some(expected) {
            return Ok(Err(invalid(format!(
                "supplied base relief {:?} disagrees with journal-derived {} under RemainingCarryingValue",
                leg.base_amount, expected.render(&book.units),
            ))));
        }
        let legs = if carrying.valuation_route.is_some() {
            let total = match remaining_carrying_relief(&mut budget, carrying.open_native, carrying.open_base, application.amount) {
                Ok(value) => value, Err(refusal) => return Ok(Err(refusal)),
            };
            let release = match allocated::release_basis(applying_ordinal, carrying.carrying_source_digest, expected, total,
                carrying.valuation_route, carrying.valuation_routes_entry, carrying.valuation_routes_digest) {
                Ok(value) => value, Err(refusal) => return Ok(Err(refusal)),
            };
            if let Err(refusal) = allocated::check_release(proposal, &release) { return Ok(Err(refusal)); }
            let tail = usize::from(release.valuation_relief.mantissa != 0) * 2;
            let Some(end) = legs.len().checked_sub(tail) else { return Ok(Err(invalid("valuation release tail is missing"))); };
            &legs[..end]
        } else {
            if has_allocated_basis(proposal) { return Ok(Err(invalid("a legacy unallocated item cannot acquire a caller-authored valuation-release basis"))); }
            legs
        };
        // This law's complete effect vector is explicit and bounded. Merely
        // finding one plausible pair somewhere in arbitrary extra legs would
        // leave other foreign valuations unchecked.
        let quoted = match differences::quoted_effects(legs, applying_ordinal, terms) {
            Ok(value) => value,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(differences::check_component(legs, applying_ordinal, terms, expected, quoted))
    })
}

#[cfg(test)]
#[path = "carrying/audit_tests.rs"]
mod audit_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use fa_money::UnitId;

    #[test]
    fn entry_prefix_memo_requires_success_exact_coordinate_and_live_context() {
        let runtime = asupersync::runtime::RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut audits = SuccessfulHistoryAudits::default();
        let book = Id128([1; 16]);
        let other_book = Id128([2; 16]);
        let at = CommitSeq(17);
        let later = CommitSeq(18);
        let mut calls = 0;

        for expected_calls in 1..=2 {
            assert!(
                audits
                    .verify_prefix(&cx, book, at, || {
                        calls += 1;
                        Err(KernelError::Corrupt("damaged Entry history".into()))
                    })
                    .is_err()
            );
            assert_eq!(calls, expected_calls);
            assert!(!audits.entry_prefix_verified);
        }
        for (book, at, expected_calls) in [
            (book, at, 3),
            (book, at, 3),
            (book, later, 4),
            (book, later, 4),
            (other_book, later, 5),
            (book, at, 6),
            (book, at, 6),
        ] {
            audits
                .verify_prefix(&cx, book, at, || {
                    calls += 1;
                    Ok(())
                })
                .unwrap();
            assert_eq!(calls, expected_calls);
            assert!(audits.entry_prefix_verified);
        }
        root.cancel_fast(asupersync::types::CancelKind::User);
        let cancelled = audits.verify_prefix(&cx, book, at, || {
            panic!("a retained successful proof must not be recomputed")
        });
        assert!(matches!(
            cancelled,
            Err(KernelError::Txn(fgdb::WriteTxnError::Interrupted(_)))
        ));
        assert_eq!(calls, 6);
    }

    #[test]
    fn partial_final_and_zero_relief_are_exact_at_i128_boundaries() {
        let cx = asupersync::Cx::detached_cancel_context();
        let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(1_000_000, 0), 4096);
        let native = |m| Amount::new(UnitId(2), m);
        let base = |m| Amount::new(UnitId(1), m);
        assert_eq!(
            remaining_carrying_relief(&mut budget, native(3), base(10), native(1)).unwrap(),
            base(3)
        );
        assert_eq!(
            remaining_carrying_relief(&mut budget, native(2), base(7), native(1)).unwrap(),
            base(4)
        );
        assert_eq!(
            remaining_carrying_relief(&mut budget, native(1), base(3), native(1)).unwrap(),
            base(3)
        );
        assert_eq!(
            remaining_carrying_relief(&mut budget, native(2), base(1), native(1)).unwrap(),
            base(0)
        );
        assert_eq!(
            remaining_carrying_relief(
                &mut budget,
                native(i128::MAX),
                base(i128::MAX),
                native(i128::MAX - 1)
            )
            .unwrap(),
            base(i128::MAX - 1)
        );
        assert!(remaining_carrying_relief(&mut budget, native(1), base(1), native(2)).is_err());
    }
}
