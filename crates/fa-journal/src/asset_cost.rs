//! Finite source-bound straight-line depreciation and amortization.
//!
//! Immutable terms select one original acquisition debit, complete normal fiscal
//! periods and a separate accumulated-cost account. Charges are cumulative
//! targets less the exact recorded charges and reversals, never caller amounts.
//! An asset taken over from other books also selects the credit beside its cost
//! that holds what those books had recognized; its schedule starts there.
//! Both charge legs retain the selected acquisition debit's exact dimensions;
//! ordinary posting still enforces destination requirements and value effectivity.
//! The source projection is only a conflict witness: every read reconstructs
//! it and the financial state from immutable controls and monetary entries.

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_model::asset_cost::SCHEMA_CHANGE_ASSET_SCHEDULE;
pub use fa_model::asset_cost::{
    AssetAmountSplit, AssetBalanceSplit, AssetChargeBasis, AssetCostKind, AssetDisposalAmounts,
    AssetDisposalKind, AssetDisposalSpec, AssetFraction, AssetImpairmentSpec, AssetScheduleSpec,
    FinalPeriodConvention, ReportingFramework,
};
use fa_model::asset_cost::{
    compute_disposal_amounts, compute_impairment_loss, compute_impairment_reversal,
    final_period_charge, split_asset_balances, split_nonnegative_amount,
};
use fa_model::entry::{
    ASSET_CHARGE_EXTENSION, ASSET_CHARGE_SCHEMA_MINOR, ASSET_DISPOSAL_EXTENSION,
    ASSET_IMPAIRMENT_EXTENSION,
};
use fa_model::symbols::{label, property, relation};
use fa_model::{
    AccountType, ApprovalRef, ControlKind, ControlPayload, Entry, EntryClass, EntryOrigin,
    EntryPayload, EntryRef, Erasable, Id128, LegPayload, Oid, PeriodRef, SupersessionKind, Writer,
    domain_digest, entry_mirrors, entry_vid,
};
use fa_money::{Amount, RoundingLaw, Side, UnitId, UnitKind};
use fa_policy::{Capability, Op, Reach};
use fa_time::{CalendarKind, DateDay, PeriodDef, PeriodKind};
use fgdb::{Database, VertexRow, WriteBatch, WriteMismatchPolicy, WriteTxn, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::genesis::{BookContext, UnitPolicy};
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{AccountRow, PeriodRow, ScalarReads, bytes, same_props, scalar_bytes};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAssetSchedule {
    pub entry: EntryRef,
    pub spec: AssetScheduleSpec,
    pub recorded_at: CommitSeq,
}

impl StoredAssetSchedule {
    /// The legs of the acquisition entry that belong to this schedule alone.
    fn governed_legs(&self) -> Vec<(VId, u16)> {
        let source = self.spec.acquisition.vid;
        core::iter::once(self.spec.acquisition_ordinal)
            .chain(self.spec.accumulated_ordinal)
            .map(|ordinal| (source, ordinal))
            .collect()
    }
}

/// Every acquisition leg that one of `schedules` names, its cost or its
/// earlier depreciation.
pub fn named_legs<'a>(
    schedules: impl IntoIterator<Item = &'a StoredAssetSchedule>,
) -> BTreeSet<(VId, u16)> {
    schedules
        .into_iter()
        .flat_map(StoredAssetSchedule::governed_legs)
        .collect()
}

/// The legs of the entry `source` that credit `accumulated` and are not among
/// `named`. One of them may be what other books had recognized of an asset
/// that the same entry brings (fa-yh4t).
#[must_use]
pub fn unnamed_credits(
    entry: &EntryPayload,
    source: VId,
    accumulated: VId,
    named: &BTreeSet<(VId, u16)>,
) -> Vec<u16> {
    (0u16..)
        .zip(&entry.legs)
        .filter(|(ordinal, leg)| {
            leg.side == Side::Credit
                && leg.account_ref == accumulated
                && !named.contains(&(source, *ordinal))
        })
        .map(|(ordinal, _)| ordinal)
        .collect()
}

/// One acquisition schedule as it stood at the register's recorded prefix.
/// All recorded charges and exact reversals contribute, regardless of their
/// effective dates. This is not an effective-as-of financial statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetRegisterRow {
    pub schedule: StoredAssetSchedule,
    pub original_cost: Amount,
    pub source_live: bool,
    pub recognized: Amount,
    pub carrying_amount: Amount,
    pub remaining_depreciable: Amount,
    /// Highest period ever charged, retained even if that charge was reversed.
    pub covered_through: Option<PeriodRef>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetRegister {
    pub known_at: CommitSeq,
    /// Stable schedule-name order, including fully recognized and reversed assets.
    pub rows: Vec<AssetRegisterRow>,
}

/// Positive source-derived asset charges through one normal fiscal period.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodAssetCharges {
    pub known_at: CommitSeq,
    pub effective_date: DateDay,
    pub charges: Vec<PreparedAssetCharge>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetScheduleRecorded {
    pub entry: EntryRef,
    pub spec: AssetScheduleSpec,
    pub recorded_at: CommitSeq,
    pub already_recorded: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetScheduleRequest {
    pub principal: VId,
    pub spec: AssetScheduleSpec,
    pub effective_date: DateDay,
    pub idempotency_key: Vec<u8>,
    pub description: Erasable<String>,
    pub approvals: Vec<ApprovalRef>,
}

impl AssetScheduleRequest {
    /// Preserve these sealed bytes when collecting approvals for registration.
    pub fn proposal(&self, book: &BookContext) -> Result<EntryPayload, KernelError> {
        asset_schedule_proposal(
            book,
            self.principal,
            &self.spec,
            self.effective_date,
            &self.idempotency_key,
            self.description.clone(),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetChargeRequest {
    pub schedule: EntryRef,
    pub through_period: PeriodRef,
    pub kind: AssetCostKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedAssetCharge {
    basis: AssetChargeBasis,
    schedule: StoredAssetSchedule,
    cost: Amount,
    target: Amount,
    recognized: Amount,
    delta: Amount,
    effective_date: DateDay,
    legs: Vec<LegPayload>,
    high_water: Option<i64>,
}

impl PreparedAssetCharge {
    pub fn basis(&self) -> &AssetChargeBasis {
        &self.basis
    }
    pub fn schedule(&self) -> &StoredAssetSchedule {
        &self.schedule
    }
    pub fn cost(&self) -> Amount {
        self.cost
    }
    pub fn target(&self) -> Amount {
        self.target
    }
    pub fn recognized(&self) -> Amount {
        self.recognized
    }
    pub fn delta(&self) -> Amount {
        self.delta
    }
    pub fn effective_date(&self) -> DateDay {
        self.effective_date
    }
    pub fn is_noop(&self) -> bool {
        self.delta.mantissa == 0
    }
    pub fn legs(&self) -> &[LegPayload] {
        &self.legs
    }

    /// Fill an empty Adjusting intent. Monetary effects and law provenance are
    /// supplied exclusively by the verified preparation, including for retries.
    pub fn proposal(&self, mut template: EntryPayload) -> Result<EntryPayload, Refusal> {
        empty_template(&template)?;
        if self.is_noop() {
            return Err(invalid(
                "the cumulative target is already recognized; no entry is needed",
            ));
        }
        if template.effective_date != self.effective_date
            || template.effective_period.as_ref() != Some(&self.basis.through_period)
        {
            return Err(invalid(
                "the charge must select its through-period and that period's last included day",
            ));
        }
        template.legs = self.legs.clone();
        template.unit_totals = EntryPayload::fold_unit_totals(&template.legs).map_err(invalid)?;
        template
            .set_asset_charge_basis(&self.basis)
            .map_err(invalid)?;
        template.validate().map_err(invalid)?;
        Ok(template)
    }
}

fn invalid(detail: impl core::fmt::Display) -> Refusal {
    invalid_with_fix(
        detail,
        "use an immutable native-currency acquisition schedule, complete normal fiscal periods and its journal-derived Adjusting charge",
    )
}

fn invalid_with_fix(detail: impl core::fmt::Display, fix: impl Into<String>) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        format!("asset cost: {detail}"),
        "plan §10.2 / Appendix B (source-bound Depreciate and Amortize)",
        fix,
    )
}

fn asset_lifecycle(detail: impl core::fmt::Display, fix: impl Into<String>) -> Refusal {
    Refusal::new(
        code::ASSET_LIFECYCLE,
        exit::REFUSAL,
        format!("asset lifecycle: {detail}"),
        "plan §6.3, §8.5 (fixed-asset disposal, impairment, and depreciation lifecycle)",
        fix,
    )
}

fn corrupt(detail: impl core::fmt::Display) -> KernelError {
    KernelError::Corrupt(format!("asset cost: {detail}"))
}

fn changed(detail: impl core::fmt::Display) -> Refusal {
    Refusal::new(
        code::PLAN_INVALIDATED,
        exit::CONFLICT,
        format!("the asset's acquisition or recognized coverage changed after review: {detail}"),
        "plan §5.10 (source-bound aggregate dependencies)",
        "prepare and review the charge again at the current prefix",
    )
}

pub(crate) fn unsupported_batch() -> Refusal {
    invalid(
        "batch Adjusting asset charges with distinct immutable acquisitions and schedules, optionally with ordinary Original or Adjusting postings without applications, corrections, pending/control effects or other aggregate derivations; charge reversals and case/scenario protocols require separate native publications",
    )
}

pub(crate) fn dependent_batch() -> Refusal {
    invalid(
        "atomic asset charges require distinct schedule and acquisition entry identities; prepare charges sharing an acquisition in separate publications",
    )
}

/// Resolve only immutable source identities after the batch factory admits
/// every planner's current whole-book Read/Post authority. Each posting still
/// independently validates the complete historical and current financial
/// state; this lookup supplies no amount, authority or freshness exception.
pub(crate) fn batch_source<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    proposal: &EntryPayload,
) -> Outcome<(VId, VId)> {
    let basis = match proposal.asset_charge_basis() {
        Ok(Some(basis)) => basis,
        Ok(None) => return Ok(Err(unsupported_batch())),
        Err(error) => return Ok(Err(invalid(error))),
    };
    let Some(row) = db.vertex(basis.schedule.vid)? else {
        return Ok(Err(invalid("the charge schedule is absent")));
    };
    let Some(schedule) = declared(&row, book.book_id)? else {
        return Ok(Err(invalid(
            "the charge does not name an immutable asset schedule",
        )));
    };
    if schedule.entry != basis.schedule {
        return Ok(Err(invalid("the charge schedule digest differs")));
    }
    Ok(Ok((schedule.entry.vid, schedule.spec.acquisition.vid)))
}

pub(crate) fn has_basis(proposal: &EntryPayload) -> bool {
    proposal
        .extensions
        .iter()
        .any(|(tag, _)| *tag == ASSET_CHARGE_EXTENSION)
}

pub(crate) fn has_disposal_or_impairment(proposal: &EntryPayload) -> bool {
    proposal
        .extensions
        .iter()
        .any(|(tag, _)| *tag == ASSET_DISPOSAL_EXTENSION || *tag == ASSET_IMPAIRMENT_EXTENSION)
}

pub(crate) fn has_lifecycle_extension(proposal: &EntryPayload) -> bool {
    has_basis(proposal) || has_disposal_or_impairment(proposal)
}

fn empty_template(proposal: &EntryPayload) -> Result<(), Refusal> {
    if proposal.class != EntryClass::ADJUSTING
        || !matches!(proposal.origin, EntryOrigin::Intent { intent_kind: 1, .. })
        || proposal.branch_id != Id128::TRUNK
        || !proposal.legs.is_empty()
        || !proposal.unit_totals.is_empty()
        || proposal.base_totals.is_some()
        || proposal.control.is_some()
        || proposal.pending.is_some()
        || !proposal.supersession.is_empty()
        || !proposal.extensions.is_empty()
    {
        return Err(invalid(
            "prepare an empty Adjusting PostEntry template without lifecycle or other computation effects",
        ));
    }
    Ok(())
}

pub(crate) fn authorize<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<()> {
    if let Err(denial) = fa_policy::admit_read(capability, capability.holder(), book.book_id)
        .and_then(|()| fa_policy::reach(capability, &Reach::whole_book(true), None))
        .and_then(|()| fa_policy::require(capability, Op::Post, "preparing an asset charge"))
    {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    Ok(crate::policy::current_at(db, book, capability)?.map(|_| ()))
}

fn period<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    selected: &PeriodRef,
    at: CommitSeq,
) -> Outcome<PeriodRow> {
    if selected.calendar != book.calendar.id {
        return Ok(Err(invalid(
            "the schedule requires the book's fiscal calendar",
        )));
    }
    let period = if crate::policy::calendar_period(book, &selected.code).is_some() {
        crate::period_creation::canonical_period_at(db, book, &selected.code, at)?
    } else {
        None
    };
    let Some(period) = period else {
        return Ok(Err(Refusal::unknown_period(&selected.code, at)));
    };
    if period.kind != PeriodKind::Normal {
        return Ok(Err(invalid(
            "asset charges require complete normal fiscal periods",
        )));
    }
    Ok(Ok(period))
}

fn normal_period_for_date<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    date: DateDay,
    at: CommitSeq,
) -> Outcome<PeriodRow> {
    let fy = match book.calendar.fiscal_year_of(date) {
        Ok(fy) => fy,
        Err(e) => return Ok(Err(invalid(e))),
    };
    let defs = match book.calendar.periods_for_year(fy) {
        Ok(defs) => defs,
        Err(e) => return Ok(Err(invalid(e))),
    };
    let Some(def) = defs
        .into_iter()
        .find(|p| p.kind == PeriodKind::Normal && date >= p.start && date < p.end)
    else {
        return Ok(Err(invalid(
            "the date does not fall within a normal fiscal period",
        )));
    };
    let Some(row) = crate::period_creation::canonical_period_at(db, book, &def.code, at)? else {
        return Ok(Err(invalid(
            "the fiscal period containing this date was not installed at this prefix",
        )));
    };
    Ok(Ok(row))
}

fn period_index(book: &BookContext, period: &PeriodRow) -> Result<i64, KernelError> {
    book.calendar
        .normal_period_index(&PeriodDef {
            code: period.code.clone(),
            fiscal_year: period.fiscal_year,
            ordinal: period.ordinal,
            kind: period.kind,
            start: period.start,
            end: period.end,
        })
        .map_err(corrupt)
}

/// A new calendar shape must contain the entire declared useful life. Monthly
/// schedules retain their original eligibility and exact period indices.
fn life_coverage(book: &BookContext, first: &PeriodRow, life: u32) -> Outcome<()> {
    if matches!(book.calendar.kind, CalendarKind::Monthly12 { .. }) {
        return Ok(Ok(()));
    }
    let Some(offset) = life.checked_sub(1) else {
        return Ok(Err(invalid(
            "useful life must contain at least one fiscal period",
        )));
    };
    let Some(last) = period_index(book, first)?.checked_add(i64::from(offset)) else {
        return Ok(Err(invalid("the scheduled fiscal period range overflows")));
    };
    match &book.calendar.kind {
        CalendarKind::Custom { years } => {
            let count = years.iter().try_fold(0i64, |total, year| {
                let periods = i64::try_from(year.bounds.len() - 1).map_err(corrupt)?;
                total
                    .checked_add(periods)
                    .ok_or_else(|| corrupt("custom period count overflow"))
            })?;
            if last >= count {
                return Ok(Err(invalid(
                    "the useful life extends beyond the custom calendar's declared normal periods",
                )));
            }
        }
        CalendarKind::Weeks { .. } | CalendarKind::Week5253 { .. } => {
            let per_year = if matches!(book.calendar.kind, CalendarKind::Week5253 { .. }) {
                13
            } else {
                12
            };
            let year = match i32::try_from(last.div_euclid(per_year)) {
                Ok(year) => year,
                Err(e) => return Ok(Err(invalid(e))),
            };
            if let Err(e) = book.calendar.periods_for_year(year) {
                return Ok(Err(invalid(e)));
            }
        }
        CalendarKind::Monthly12 { .. } => {}
    }
    Ok(Ok(()))
}

pub(crate) fn source_guard_vid(book: Id128, source: VId) -> VId {
    let digest = domain_digest(
        b"fa:vid:asset-source:v1",
        &[&book.0, &source.0.to_le_bytes()],
    );
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    VId(u128::from_le_bytes(id))
}

fn guard_bytes(book: Id128, source: EntryRef, last: EntryRef) -> Result<Vec<u8>, KernelError> {
    let mut writer = Writer::new();
    writer.bytes(b"fa:asset-source-guard:v1").fixed(&book.0);
    source.encode(&mut writer);
    last.encode(&mut writer);
    Ok(writer.finish().map_err(fa_model::EntryError::from)?)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ScheduleSegment {
    cost: i128,
    salvage: i128,
    base_accum: i128,
    base_elapsed: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LifecycleSnapshot {
    active_cost: i128,
    active_salvage: i128,
    recognized: i128,
    high_water: Option<i64>,
    covered_through: Option<PeriodRef>,
    segment: ScheduleSegment,
    unimpaired: ScheduleSegment,
    retired_by: Option<EntryRef>,
    net_impairment: i128,
    impairment_framework: Option<ReportingFramework>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StateVersion {
    active_cost: i128,
    active_salvage: i128,
    recognized: i128,
    high_water: Option<i64>,
    retired_by: Option<EntryRef>,
    net_impairment: i128,
    impairment_framework: Option<ReportingFramework>,
    segment: ScheduleSegment,
    unimpaired: ScheduleSegment,
}

struct ChargeState {
    active_cost: i128,
    active_salvage: i128,
    /// What the acquisition entry itself credited to the accumulated account.
    taken_over: i128,
    recognized: i128,
    high_water: Option<i64>,
    covered_through: Option<PeriodRef>,
    segment: ScheduleSegment,
    unimpaired: ScheduleSegment,
    retired_by: Option<EntryRef>,
    net_impairment: i128,
    impairment_framework: Option<ReportingFramework>,
    active_events: Vec<VId>,
    snapshots: BTreeMap<VId, LifecycleSnapshot>,
    versions: Vec<(CommitSeq, StateVersion)>,
}

impl ChargeState {
    fn initial(recorded: CommitSeq, cost: i128, salvage: i128, taken_over: i128) -> Self {
        let seg = ScheduleSegment {
            cost,
            salvage,
            base_accum: taken_over,
            base_elapsed: 0,
        };
        let mut s = Self {
            active_cost: cost,
            active_salvage: salvage,
            taken_over,
            recognized: taken_over,
            high_water: None,
            covered_through: None,
            segment: seg.clone(),
            unimpaired: seg,
            retired_by: None,
            net_impairment: 0,
            impairment_framework: None,
            active_events: Vec::new(),
            snapshots: BTreeMap::new(),
            versions: Vec::new(),
        };
        s.push_version(recorded);
        s
    }

    /// Whether later entries still count beside the acquisition entry. Its
    /// exact reversal takes back what it brought and nothing else.
    fn has_standing_activity(&self) -> bool {
        self.recognized != self.taken_over
            || self.retired_by.is_some()
            || !self.active_events.is_empty()
    }

    fn snapshot(&self) -> LifecycleSnapshot {
        LifecycleSnapshot {
            active_cost: self.active_cost,
            active_salvage: self.active_salvage,
            recognized: self.recognized,
            high_water: self.high_water,
            covered_through: self.covered_through.clone(),
            segment: self.segment.clone(),
            unimpaired: self.unimpaired.clone(),
            retired_by: self.retired_by,
            net_impairment: self.net_impairment,
            impairment_framework: self.impairment_framework,
        }
    }

    fn restore(&mut self, snap: LifecycleSnapshot) {
        self.active_cost = snap.active_cost;
        self.active_salvage = snap.active_salvage;
        self.recognized = snap.recognized;
        self.high_water = snap.high_water;
        self.covered_through = snap.covered_through;
        self.segment = snap.segment;
        self.unimpaired = snap.unimpaired;
        self.retired_by = snap.retired_by;
        self.net_impairment = snap.net_impairment;
        self.impairment_framework = snap.impairment_framework;
    }

    fn version(&self) -> StateVersion {
        StateVersion {
            active_cost: self.active_cost,
            active_salvage: self.active_salvage,
            recognized: self.recognized,
            high_water: self.high_water,
            retired_by: self.retired_by,
            net_impairment: self.net_impairment,
            impairment_framework: self.impairment_framework,
            segment: self.segment.clone(),
            unimpaired: self.unimpaired.clone(),
        }
    }

    fn push_version(&mut self, at: CommitSeq) {
        let v = self.version();
        self.versions.push((at, v));
    }

    fn version_at(&self, at: CommitSeq) -> Option<&StateVersion> {
        let idx = self.versions.partition_point(|(seq, _)| *seq <= at);
        idx.checked_sub(1).map(|i| &self.versions[i].1)
    }

    fn standing_lifecycle_after(
        &self,
        entries: &BTreeMap<VId, (Entry, CommitSeq)>,
        target_recorded: CommitSeq,
    ) -> Option<VId> {
        self.active_events.iter().copied().find(|event_vid| {
            self.snapshots.contains_key(event_vid)
                && entries
                    .get(event_vid)
                    .is_some_and(|(_, seq)| *seq > target_recorded)
        })
    }
}

fn segment_target(
    seg: &ScheduleSegment,
    unit: UnitId,
    elapsed_total: u32,
    life: u32,
    law: RoundingLaw,
) -> Result<i128, KernelError> {
    let clamped = elapsed_total.min(life);
    if clamped <= seg.base_elapsed {
        return Ok(seg.base_accum);
    }
    let remaining_life = life
        .checked_sub(seg.base_elapsed)
        .ok_or_else(|| corrupt("remaining life underflow"))?;
    if remaining_life == 0 {
        return Ok(seg.base_accum);
    }
    let seg_elapsed = clamped - seg.base_elapsed;
    let start_carrying = seg
        .cost
        .checked_sub(seg.base_accum)
        .ok_or_else(|| corrupt("segment carrying underflow"))?;
    if start_carrying <= seg.salvage {
        return Ok(seg.base_accum);
    }
    let seg_charge = fa_money::straight_line::cumulative(
        Amount::new(unit, start_carrying),
        Amount::new(unit, seg.salvage),
        seg_elapsed.min(remaining_life),
        remaining_life,
        law,
    )
    .map_err(corrupt)?
    .mantissa;
    seg.base_accum
        .checked_add(seg_charge)
        .ok_or_else(|| corrupt("segment target overflow"))
}

struct History {
    entries: BTreeMap<VId, (Entry, CommitSeq)>,
    schedules: BTreeMap<VId, StoredAssetSchedule>,
    states: BTreeMap<VId, ChargeState>,
    heads: BTreeMap<VId, (EntryRef, EntryRef)>,
    corrected: BTreeMap<VId, Vec<(VId, SupersessionKind)>>,
    applied_sources: BTreeSet<(VId, u16)>,
}

fn declared(row: &VertexRow, book: Id128) -> Result<Option<StoredAssetSchedule>, KernelError> {
    if !row.labels.contains(&label::ENTRY) {
        return Ok(None);
    }
    let entry = Entry::decode(&bytes(row, property::FA_PAYLOAD, "asset schedule")?)?;
    declared_entry(row, book, &entry)
}

fn declared_entry(
    row: &VertexRow,
    book: Id128,
    entry: &Entry,
) -> Result<Option<StoredAssetSchedule>, KernelError> {
    let Some(ControlPayload::SchemaChange {
        kind: SCHEMA_CHANGE_ASSET_SCHEDULE,
        canonical_bytes,
    }) = &entry.proposal.control
    else {
        return Ok(None);
    };
    if entry.proposal.class != EntryClass::SCHEMA_CONTROL
        || entry.proposal.book_id != book
        || entry.proposal.branch_id != Id128::TRUNK
        || !matches!(
            entry.proposal.origin,
            EntryOrigin::Control {
                control_kind: ControlKind::CHART_INSTALL,
                ..
            }
        )
        || !same_props(&row.props, &entry_mirrors(entry)?)
    {
        return Err(corrupt("schedule control or mirrors differ"));
    }
    let spec = AssetScheduleSpec::decode(canonical_bytes).map_err(corrupt)?;
    Ok(Some(StoredAssetSchedule {
        entry: EntryRef {
            vid: row.vid,
            entry_digest: entry.entry_digest,
        },
        spec,
        recorded_at: row.created_at,
    }))
}

fn live_source(history: &History, source: VId) -> Result<bool, Refusal> {
    live_source_at(history, source, None)
}

fn live_source_at(history: &History, source: VId, at: Option<CommitSeq>) -> Result<bool, Refusal> {
    let mut current = source;
    let mut live = true;
    let mut seen = BTreeSet::new();
    while let Some(all) = history.corrected.get(&current) {
        let corrections = all
            .iter()
            .filter(|(vid, _)| {
                at.is_none_or(|at| {
                    history
                        .entries
                        .get(vid)
                        .is_some_and(|(_, recorded)| *recorded <= at)
                })
            })
            .collect::<Vec<_>>();
        if corrections.is_empty() {
            break;
        }
        if corrections.len() != 1
            || corrections[0].1 != SupersessionKind::Reverses
            || !seen.insert(current)
        {
            return Err(invalid(
                "the acquisition has an unsupported correction lineage",
            ));
        }
        current = corrections[0].0;
        live = !live;
    }
    Ok(live)
}

fn source_leg<'a>(
    history: &'a History,
    schedule: &StoredAssetSchedule,
) -> Result<&'a LegPayload, Refusal> {
    let spec = &schedule.spec;
    let (entry, recorded) = history
        .entries
        .get(&spec.acquisition.vid)
        .ok_or_else(|| invalid("the acquisition is absent"))?;
    let source = &entry.proposal;
    let leg = source
        .legs
        .get(usize::from(spec.acquisition_ordinal))
        .ok_or_else(|| invalid("the acquisition leg ordinal is absent"))?;
    if entry.entry_digest != spec.acquisition.entry_digest
        || *recorded >= schedule.recorded_at
        || !matches!(source.class, EntryClass::ORIGINAL | EntryClass::MIGRATION)
        || source.pending.is_some()
        || !source.supersession.is_empty()
        || source.has_effect_extension()
        || source.base_totals.is_some()
        || leg.side != Side::Debit
        || leg.amount.mantissa <= 0
        || leg.base_amount.is_some()
        || !leg.settles.is_empty()
        || spec.salvage.unit != leg.amount.unit
        || spec.salvage.mantissa < 0
        || spec.salvage.mantissa > leg.amount.mantissa
        || history
            .applied_sources
            .contains(&(spec.acquisition.vid, spec.acquisition_ordinal))
        || spec.expense_account == spec.accumulated_account
        || leg.account_ref == spec.accumulated_account
        || leg.account_ref == spec.expense_account
    {
        return Err(invalid(
            "the schedule needs one digest-bound positive asset debit of an Original or imported entry, native cost, salvage at most cost and distinct destinations",
        ));
    }
    Ok(leg)
}

/// What other books had recognized before this schedule: the amount of the
/// credit its terms name beside the cost, or zero for an asset that starts
/// here (fa-yh4t). It must look like the schedule's own charges, because a
/// disposal takes both back together.
fn taken_over(history: &History, schedule: &StoredAssetSchedule) -> Result<i128, Refusal> {
    let spec = &schedule.spec;
    let Some(ordinal) = spec.accumulated_ordinal else {
        return Ok(0);
    };
    let cost = source_leg(history, schedule)?;
    let source = spec.acquisition.vid;
    let refused = |why: &str| {
        invalid_with_fix(
            format!(
                "leg {ordinal} of entry {:032x} cannot be the depreciation taken over with this asset: {why}",
                source.0
            ),
            format!(
                "`fa entry show {:032x}` lists its legs; name the credit to the accumulated account that belongs to this asset alone. One credit for several assets has to be reversed and posted again with a leg for each",
                source.0
            ),
        )
    };
    let leg = history
        .entries
        .get(&source)
        .and_then(|(entry, _)| entry.proposal.legs.get(usize::from(ordinal)))
        .ok_or_else(|| refused("the entry has no such leg"))?;
    if leg.side != Side::Credit || leg.account_ref != spec.accumulated_account {
        return Err(refused("it does not credit the accumulated account"));
    }
    if leg.amount.unit != cost.amount.unit
        || leg.amount.mantissa <= 0
        || leg.base_amount.is_some()
        || !leg.settles.is_empty()
        || history.applied_sources.contains(&(source, ordinal))
    {
        return Err(refused(
            "it must be one positive amount in the currency of the cost, with nothing applied to it",
        ));
    }
    if leg.dimension_set != cost.dimension_set {
        return Err(refused("its dimensions differ from those of the cost"));
    }
    let depreciable = cost
        .amount
        .mantissa
        .checked_sub(spec.salvage.mantissa)
        .ok_or_else(|| refused("the cost less salvage overflows"))?;
    if leg.amount.mantissa > depreciable {
        return Err(refused("it is more than the cost less salvage"));
    }
    Ok(leg.amount.mantissa)
}

/// An imported entry can be scheduled once it counts (plan §8.6). A finalized
/// run never changes again, so this holds from then on.
fn imported_source_counts<V: Vfs + Clone>(
    db: &Database<V>,
    source: &Entry,
    at: CommitSeq,
) -> Outcome<()> {
    let EntryOrigin::Migration { run_ref, .. } = &source.proposal.origin else {
        return Ok(Ok(()));
    };
    let mut runs = BTreeMap::new();
    if crate::migration::visible_at(db, source, at, &mut runs)? {
        return Ok(Ok(()));
    }
    let run = run_ref.0;
    let (why, fix) = if runs.values().any(|run| run.is_open()) {
        (
            "its migration run is still open",
            format!(
                "`fa migrate show {run:032x}` shows how far the run is; finalize it with `fa migrate finalize {run:032x} --plan-out <file>` and two approvals, then schedule the asset"
            ),
        )
    } else {
        (
            "its migration run was abandoned, or it is dated before the run's opening day",
            format!(
                "`fa migrate show {run:032x}` shows the run; schedule the asset from the entry that brought its balance into the books"
            ),
        )
    };
    Ok(Err(invalid_with_fix(
        format!("the acquisition does not count in the books: {why}"),
        fix,
    )))
}

fn charge_legs(
    spec: &AssetScheduleSpec,
    amount: Amount,
    dimensions: &[(u32, VId)],
) -> Vec<LegPayload> {
    if amount.mantissa == 0 {
        return Vec::new();
    }
    let mut legs = vec![
        LegPayload::simple(Side::Debit, spec.expense_account, amount),
        LegPayload::simple(Side::Credit, spec.accumulated_account, amount),
    ];
    for leg in &mut legs {
        leg.dimension_set = dimensions.to_vec();
    }
    legs
}

fn disposal_legs(
    schedule: &AssetScheduleSpec,
    source_account: VId,
    spec: &AssetDisposalSpec,
    final_dep: Amount,
    disposed_accum_total: Amount,
    amounts: &AssetDisposalAmounts,
    dimensions: &[(u32, VId)],
) -> Vec<LegPayload> {
    let mut legs = Vec::new();
    let tag = |mut leg: LegPayload| {
        leg.dimension_set = dimensions.to_vec();
        leg
    };
    if final_dep.mantissa > 0 {
        legs.push(tag(LegPayload::simple(
            Side::Debit,
            schedule.expense_account,
            final_dep,
        )));
        legs.push(tag(LegPayload::simple(
            Side::Credit,
            schedule.accumulated_account,
            final_dep,
        )));
    }
    if disposed_accum_total.mantissa > 0 {
        legs.push(tag(LegPayload::simple(
            Side::Debit,
            schedule.accumulated_account,
            disposed_accum_total,
        )));
    }
    if spec.proceeds.mantissa > 0
        && let Some(proceeds_acc) = spec.proceeds_account
    {
        legs.push(tag(LegPayload::simple(
            Side::Debit,
            proceeds_acc,
            spec.proceeds,
        )));
    }
    legs.push(tag(LegPayload::simple(
        Side::Credit,
        source_account,
        amounts.disposed_cost,
    )));
    let gain = amounts.gain_credit();
    let loss = amounts.loss_debit();
    if gain.mantissa > 0 {
        legs.push(tag(LegPayload::simple(
            Side::Credit,
            spec.gain_loss_account,
            gain,
        )));
    } else if loss.mantissa > 0 {
        legs.push(tag(LegPayload::simple(
            Side::Debit,
            spec.gain_loss_account,
            loss,
        )));
    }
    legs
}

fn impairment_legs(
    schedule: &AssetScheduleSpec,
    spec: &AssetImpairmentSpec,
    amount: Amount,
    dimensions: &[(u32, VId)],
) -> Vec<LegPayload> {
    if amount.mantissa == 0 {
        return Vec::new();
    }
    let mut legs = if spec.is_reversal {
        vec![
            LegPayload::simple(Side::Debit, schedule.accumulated_account, amount),
            LegPayload::simple(Side::Credit, spec.impairment_loss_account, amount),
        ]
    } else {
        vec![
            LegPayload::simple(Side::Debit, spec.impairment_loss_account, amount),
            LegPayload::simple(Side::Credit, schedule.accumulated_account, amount),
        ]
    };
    for leg in &mut legs {
        leg.dimension_set = dimensions.to_vec();
    }
    legs
}

fn event_period_coverage(
    state: &ChargeState,
    schedule: &AssetScheduleSpec,
    unit: UnitId,
    first_idx: i64,
    event_period_idx: i64,
    event_kind: &str,
) -> Result<(u32, i128), Refusal> {
    if event_period_idx < first_idx {
        return Err(invalid(format!(
            "{event_kind} period cannot precede the schedule's first period"
        )));
    }
    let prior_elapsed = u32::try_from(event_period_idx - first_idx)
        .map_err(invalid)?
        .min(schedule.useful_life_periods);
    let prior_target = segment_target(
        &state.segment,
        unit,
        prior_elapsed,
        schedule.useful_life_periods,
        schedule.rounding_law,
    )
    .map_err(|e| invalid(e.to_string()))?;
    if state.recognized < prior_target {
        return Err(asset_lifecycle(
            format!(
                "asset schedule `{}` has unposted prior-period depreciation before this {event_kind} (recognized {} < required cumulative {} through prior period); post depreciation through the preceding period first",
                schedule.name, state.recognized, prior_target
            ),
            format!(
                "post prior-period depreciation first with `fa depreciate --schedule {} --period <period>` through the preceding period",
                schedule.name
            ),
        ));
    }
    let event_elapsed = prior_elapsed
        .saturating_add(1)
        .min(schedule.useful_life_periods);
    let event_target = segment_target(
        &state.segment,
        unit,
        event_elapsed,
        schedule.useful_life_periods,
        schedule.rounding_law,
    )
    .map_err(|e| invalid(e.to_string()))?;
    if state.recognized > event_target {
        return Err(asset_lifecycle(
            format!(
                "asset schedule `{}` already has depreciation recognized beyond this {event_kind} period (recognized {} > cumulative {} through event period); reverse later charges first",
                schedule.name, state.recognized, event_target
            ),
            format!(
                "reverse later depreciation entries on `{}` with `fa reverse <vid> --reason DataEntryError` before recording this {event_kind}",
                schedule.name
            ),
        ));
    }
    let uncharged_in_event_period = event_target.saturating_sub(state.recognized).max(0);
    let event_period_covered = uncharged_in_event_period == 0
        && (event_target > prior_target
            || state.high_water.is_some_and(|hw| hw >= event_period_idx));
    let elapsed_so_far = if event_period_covered {
        event_elapsed
    } else {
        prior_elapsed
    };
    Ok((elapsed_so_far, uncharged_in_event_period))
}

fn compute_disposal_math(
    state: &ChargeState,
    schedule: &AssetScheduleSpec,
    spec: &AssetDisposalSpec,
    unit: UnitId,
    first_idx: i64,
    disposal_period_idx: i64,
) -> Result<(Amount, AssetBalanceSplit, AssetDisposalAmounts, u32), Refusal> {
    if let Some(retired) = state.retired_by {
        return Err(asset_lifecycle(
            format!(
                "asset schedule `{}` was already fully retired by disposal {:032x}",
                schedule.name, retired.vid.0
            ),
            format!(
                "reverse disposal {:032x} with `fa reverse {:032x} --reason DataEntryError` before recording another disposal",
                retired.vid.0, retired.vid.0
            ),
        ));
    }
    if spec.proceeds.unit != unit {
        return Err(invalid(
            "disposal proceeds must use the schedule's native unit",
        ));
    }
    let (elapsed_so_far, uncharged_in_event_period) = event_period_coverage(
        state,
        schedule,
        unit,
        first_idx,
        disposal_period_idx,
        "disposal",
    )?;
    let final_dep = match spec.final_period {
        FinalPeriodConvention::None => Amount::new(unit, 0),
        FinalPeriodConvention::Half | FinalPeriodConvention::Full => {
            if uncharged_in_event_period == 0 {
                Amount::new(unit, 0)
            } else {
                let share_dep = split_nonnegative_amount(
                    Amount::new(unit, uncharged_in_event_period),
                    spec.fraction,
                    spec.rounding_law,
                )
                .ok_or_else(|| invalid("final-period disposal share split overflow"))?
                .disposed;
                final_period_charge(share_dep, spec.final_period, spec.rounding_law)
                    .ok_or_else(|| invalid("final-period depreciation calculation failed"))?
            }
        }
    };
    let split = split_asset_balances(
        Amount::new(unit, state.active_cost),
        Amount::new(unit, state.recognized),
        Amount::new(unit, state.active_salvage),
        spec.fraction,
        spec.rounding_law,
    )
    .ok_or_else(|| invalid("partial-disposal balance split failed"))?;
    let disposed_accum_mantissa = split
        .accumulated
        .disposed
        .mantissa
        .checked_add(final_dep.mantissa)
        .ok_or_else(|| invalid("disposal accumulated depreciation overflow"))?
        .min(split.cost.disposed.mantissa);
    let disposed_accum_total = Amount::new(unit, disposed_accum_mantissa);
    let amounts =
        compute_disposal_amounts(split.cost.disposed, disposed_accum_total, spec.proceeds)
            .ok_or_else(|| invalid("disposal gain/loss calculation failed"))?;
    Ok((final_dep, split, amounts, elapsed_so_far))
}

fn compute_impairment_math(
    state: &ChargeState,
    schedule: &AssetScheduleSpec,
    spec: &AssetImpairmentSpec,
    unit: UnitId,
    first_idx: i64,
    impairment_period_idx: i64,
) -> Result<(Amount, Amount, Option<Amount>, u32), Refusal> {
    if let Some(retired) = state.retired_by {
        return Err(asset_lifecycle(
            format!(
                "asset schedule `{}` was already fully retired by disposal {:032x}",
                schedule.name, retired.vid.0
            ),
            format!(
                "reverse disposal {:032x} with `fa reverse {:032x} --reason DataEntryError` before impairing `{}`",
                retired.vid.0, retired.vid.0, schedule.name
            ),
        ));
    }
    if spec.recoverable_amount.unit != unit {
        return Err(invalid(
            "impairment recoverable amount must use the schedule's native unit",
        ));
    }
    if spec.is_reversal
        && (!spec.framework.allows_impairment_reversal()
            || state.impairment_framework == Some(ReportingFramework::UsGaap))
    {
        return Err(asset_lifecycle(
            "impairment reversals are prohibited under US GAAP; only IFRS permits reversal up to unimpaired carrying amount",
            "under US GAAP an impairment loss is permanent; to correct an erroneous impairment entry use `fa reverse <vid> --reason DataEntryError`, or under IFRS record with `--framework ifrs --reversal`",
        ));
    }
    let (elapsed_so_far, _) = event_period_coverage(
        state,
        schedule,
        unit,
        first_idx,
        impairment_period_idx,
        "impairment",
    )?;
    let carrying_mantissa = state
        .active_cost
        .checked_sub(state.recognized)
        .ok_or_else(|| invalid("carrying amount underflow"))?;
    let carrying = Amount::new(unit, carrying_mantissa);
    if !spec.is_reversal {
        if let Some(existing_fw) = state.impairment_framework
            && existing_fw != spec.framework
        {
            return Err(asset_lifecycle(
                format!(
                    "schedule `{}` already recorded impairment under `{}`; cannot switch to `{}`",
                    schedule.name,
                    existing_fw.name(),
                    spec.framework.name()
                ),
                format!(
                    "use `--framework {}`, or reverse prior impairment entries on `{}` with `fa reverse <vid> --reason DataEntryError` before changing frameworks",
                    existing_fw.name(),
                    schedule.name
                ),
            ));
        }
        let loss = compute_impairment_loss(carrying, spec.recoverable_amount)
            .ok_or_else(|| invalid("impairment loss calculation failed"))?;
        if loss.mantissa <= 0 {
            return Err(asset_lifecycle(
                "recoverable amount is at least current carrying amount; no impairment loss exists",
                "inspect carrying amount with `fa verify assets --json`; record an impairment only when recoverable amount is strictly below carrying amount",
            ));
        }
        Ok((carrying, loss, None, elapsed_so_far))
    } else {
        if state.net_impairment <= 0 {
            return Err(asset_lifecycle(
                "no prior impairment loss exists on this schedule to reverse",
                "inspect net impairment with `fa verify assets --json`; an IFRS impairment reversal requires a standing impairment loss",
            ));
        }
        let unimpaired_accum = segment_target(
            &state.unimpaired,
            unit,
            elapsed_so_far,
            schedule.useful_life_periods,
            schedule.rounding_law,
        )
        .map_err(|e| invalid(e.to_string()))?;
        let unimpaired_cap = Amount::new(
            unit,
            state
                .unimpaired
                .cost
                .checked_sub(unimpaired_accum)
                .ok_or_else(|| invalid("unimpaired carrying cap underflow"))?,
        );
        let raw_recovery = compute_impairment_reversal(
            spec.framework,
            carrying,
            unimpaired_cap,
            spec.recoverable_amount,
        )
        .map_err(invalid)?;
        let capped = raw_recovery.mantissa.min(state.net_impairment);
        if capped <= 0 {
            return Err(asset_lifecycle(
                "no positive impairment reversal is admissible below the unimpaired carrying ceiling",
                "inspect carrying amount with `fa verify assets --json`; IFRS limits impairment reversal to the asset's unimpaired carrying ceiling",
            ));
        }
        Ok((
            carrying,
            Amount::new(unit, capped),
            Some(unimpaired_cap),
            elapsed_so_far,
        ))
    }
}

fn recognized_ceiling<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    schedule: &StoredAssetSchedule,
    state: &ChargeState,
    unit: UnitId,
    at: CommitSeq,
) -> Result<i128, KernelError> {
    let Some(high) = state.high_water else {
        return Ok(state.segment.base_accum);
    };
    let first =
        period(db, book, &schedule.spec.first_period, at)?.map_err(|r| corrupt(r.message))?;
    let elapsed = u32::try_from(high - period_index(book, &first)? + 1).map_err(corrupt)?;
    segment_target(
        &state.segment,
        unit,
        elapsed,
        schedule.spec.useful_life_periods,
        schedule.spec.rounding_law,
    )
}

/// A single ordered fold validates each original cumulative target, exact
/// reversal and conflict projection. There is no recursive prefix replay.
fn history<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    at: CommitSeq,
) -> Result<History, KernelError> {
    crate::entry_history::verify_entry_history(db, cx, book, Some(at))?;
    let rows = crate::op_witness::vertices_at(db, at)?;
    let mut ordered = Vec::new();
    for row in &rows {
        if row.labels.contains(&label::ENTRY) {
            let Some((entry, recorded)) = crate::post::read_entry_at(db, row.vid, at)? else {
                continue;
            };
            let schedule = declared_entry(row, book.book_id, &entry)?;
            ordered.push((recorded, row.vid, entry, schedule));
        }
    }
    ordered.sort_by_key(|(at, vid, _, _)| (*at, *vid));
    let mut result = History {
        entries: BTreeMap::new(),
        schedules: BTreeMap::new(),
        states: BTreeMap::new(),
        heads: BTreeMap::new(),
        corrected: BTreeMap::new(),
        applied_sources: BTreeSet::new(),
    };
    let mut names = BTreeSet::new();
    // The legs schedules rest on: each cost, and each depreciation taken over.
    let mut governed_legs = BTreeSet::new();
    for (recorded, vid, entry, schedule) in ordered {
        cx.query()
            .checkpoint()
            .map_err(WriteTxnError::Interrupted)?;
        let reference = EntryRef {
            vid,
            entry_digest: entry.entry_digest,
        };
        if let Some(schedule) = schedule {
            if !names.insert(schedule.spec.name.clone())
                || !schedule
                    .governed_legs()
                    .into_iter()
                    .all(|leg| governed_legs.insert(leg))
            {
                return Err(corrupt(
                    "duplicate immutable schedule name or acquisition leg",
                ));
            }
            let source_cost = source_leg(&result, &schedule)
                .map_err(|r| corrupt(r.message))?
                .amount;
            let earlier = taken_over(&result, &schedule).map_err(|r| corrupt(r.message))?;
            let source = &result.entries[&schedule.spec.acquisition.vid].0;
            if let Err(r) = imported_source_counts(db, source, recorded)? {
                return Err(corrupt(r.message));
            }
            if !live_source(&result, schedule.spec.acquisition.vid)
                .map_err(|r| corrupt(r.message))?
            {
                return Err(corrupt(
                    "schedule was declared against a reversed acquisition",
                ));
            }
            result.heads.insert(
                schedule.spec.acquisition.vid,
                (schedule.spec.acquisition, reference),
            );
            result.states.insert(
                vid,
                ChargeState::initial(
                    recorded,
                    source_cost.mantissa,
                    schedule.spec.salvage.mantissa,
                    earlier,
                ),
            );
            result.schedules.insert(vid, schedule);
        }
        if let Some(basis) = entry.proposal.asset_charge_basis().map_err(corrupt)? {
            let schedule = result
                .schedules
                .get(&basis.schedule.vid)
                .ok_or_else(|| corrupt("charge has no earlier schedule"))?;
            if schedule.entry != basis.schedule {
                return Err(corrupt("charge schedule digest differs"));
            }
            let source = source_leg(&result, schedule).map_err(|r| corrupt(r.message))?;
            let cost = source.amount;
            let dimensions = source.dimension_set.clone();
            let delta = if entry.proposal.class == EntryClass::ADJUSTING {
                if basis.known_at < schedule.recorded_at || basis.known_at >= recorded {
                    return Err(corrupt(
                        "charge observation does not precede publication or its schedule",
                    ));
                }
                if !live_source(&result, schedule.spec.acquisition.vid)
                    .map_err(|r| corrupt(r.message))?
                    || !live_source_at(&result, schedule.spec.acquisition.vid, Some(basis.known_at))
                        .map_err(|r| corrupt(r.message))?
                {
                    return Err(corrupt("charge used a reversed acquisition"));
                }
                let first = period(db, book, &schedule.spec.first_period, basis.known_at)?
                    .map_err(|r| corrupt(r.message))?;
                let selected = period(db, book, &basis.through_period, basis.known_at)?
                    .map_err(|r| corrupt(r.message))?;
                let state = result
                    .states
                    .get_mut(&basis.schedule.vid)
                    .ok_or_else(|| corrupt("missing charge state"))?;
                if state.retired_by.is_some() {
                    return Err(corrupt("charge posted against a retired asset schedule"));
                }
                let Some(observed) = state.version_at(basis.known_at).cloned() else {
                    return Err(corrupt("charge has no state at its reviewed prefix"));
                };
                if observed != state.version() {
                    return Err(corrupt(
                        "the reviewed asset state changed before its charge was published",
                    ));
                }
                let selected_index = period_index(book, &selected)?;
                let elapsed = u32::try_from(selected_index - period_index(book, &first)? + 1)
                    .map_err(corrupt)?;
                if state.high_water.is_some_and(|high| selected_index < high) {
                    return Err(corrupt("charge moved behind its historical coverage"));
                }
                let target_mantissa = segment_target(
                    &state.segment,
                    cost.unit,
                    elapsed,
                    schedule.spec.useful_life_periods,
                    schedule.spec.rounding_law,
                )?;
                let delta = target_mantissa
                    .checked_sub(state.recognized)
                    .ok_or_else(|| corrupt("charge difference overflow"))?;
                if delta <= 0
                    || entry.proposal.legs
                        != charge_legs(&schedule.spec, Amount::new(cost.unit, delta), &dimensions)
                    || entry.proposal.effective_period.as_ref() != Some(&basis.through_period)
                    || entry.proposal.effective_date != selected.end.pred().map_err(corrupt)?
                    || entry.proposal.extensions.len() != 1
                    || entry.proposal.base_totals.is_some()
                    || entry.proposal.pending.is_some()
                    || !entry.proposal.supersession.is_empty()
                {
                    return Err(corrupt(
                        "recorded charge differs from its exact cumulative law",
                    ));
                }
                state.high_water = Some(selected_index);
                state.covered_through = Some(basis.through_period.clone());
                state.active_events.push(vid);
                delta
            } else if entry.proposal.class == EntryClass::REVERSAL {
                if entry.proposal.supersession.len() != 1
                    || entry.proposal.supersession[0].kind != SupersessionKind::Reverses
                {
                    return Err(corrupt("charge reversal has invalid lineage"));
                }
                let target = entry.proposal.supersession[0].target;
                let (original, original_recorded) = result
                    .entries
                    .get(&target.vid)
                    .ok_or_else(|| corrupt("charge reversal target is absent"))?;
                let original_recorded = *original_recorded;
                if original.entry_digest != target.entry_digest
                    || !crate::post::exact_side_swap(&original.proposal, &entry.proposal)
                {
                    return Err(corrupt(
                        "charge reversal is not its target's exact negation",
                    ));
                }
                let leg = entry
                    .proposal
                    .legs
                    .get(1)
                    .ok_or_else(|| corrupt("charge reversal lacks its contra leg"))?;
                let delta = if leg.side == Side::Credit {
                    leg.amount.mantissa
                } else {
                    leg.amount
                        .mantissa
                        .checked_neg()
                        .ok_or_else(|| corrupt("charge reversal negation overflow"))?
                };
                if let Some(state) = result.states.get(&basis.schedule.vid)
                    && state
                        .standing_lifecycle_after(&result.entries, original_recorded)
                        .is_some()
                {
                    return Err(corrupt(
                        "charge reversal precedes a standing disposal or impairment; reverse later lifecycle events first",
                    ));
                }
                if let Some(state) = result.states.get_mut(&basis.schedule.vid) {
                    if delta < 0 {
                        if let Some(pos) =
                            state.active_events.iter().rposition(|v| *v == target.vid)
                        {
                            state.active_events.remove(pos);
                        }
                    } else {
                        state.active_events.push(vid);
                    }
                }
                delta
            } else {
                return Err(corrupt("asset basis on an unsupported entry class"));
            };
            let state = result
                .states
                .get_mut(&basis.schedule.vid)
                .ok_or_else(|| corrupt("missing charge state"))?;
            state.recognized = state
                .recognized
                .checked_add(delta)
                .ok_or_else(|| corrupt("recognized amount overflow"))?;
            let max_dep = state
                .active_cost
                .checked_sub(state.active_salvage)
                .ok_or_else(|| corrupt("active cost less salvage underflow"))?;
            if state.recognized < 0 || state.recognized > max_dep {
                return Err(corrupt(
                    "recognized amount escaped the cost less salvage bound",
                ));
            }
            if state.recognized
                > recognized_ceiling(db, book, schedule, state, cost.unit, recorded)?
            {
                return Err(corrupt(
                    "recognized amount exceeds the cumulative target at recorded coverage",
                ));
            }
            state.push_version(recorded);
            result.heads.insert(
                schedule.spec.acquisition.vid,
                (schedule.spec.acquisition, reference),
            );
        }
        if let Some(disp) = entry.proposal.asset_disposal().map_err(corrupt)? {
            let schedule = result
                .schedules
                .get(&disp.schedule.vid)
                .ok_or_else(|| corrupt("disposal has no earlier schedule"))?;
            if schedule.entry != disp.schedule {
                return Err(corrupt("disposal schedule digest differs"));
            }
            let source = source_leg(&result, schedule).map_err(|r| corrupt(r.message))?;
            let cost = source.amount;
            let source_account = source.account_ref;
            let dimensions = source.dimension_set.clone();
            if entry.proposal.class == EntryClass::ADJUSTING {
                if disp.known_at < schedule.recorded_at || disp.known_at >= recorded {
                    return Err(corrupt(
                        "disposal observation does not precede publication or its schedule",
                    ));
                }
                if !live_source(&result, schedule.spec.acquisition.vid)
                    .map_err(|r| corrupt(r.message))?
                {
                    return Err(corrupt("disposal used a reversed acquisition"));
                }
                let first = period(db, book, &schedule.spec.first_period, disp.known_at)?
                    .map_err(|r| corrupt(r.message))?;
                let first_idx = period_index(book, &first)?;
                let disp_period =
                    normal_period_for_date(db, book, disp.disposal_date, disp.known_at)?
                        .map_err(|r| corrupt(r.message))?;
                let disp_period_idx = period_index(book, &disp_period)?;
                let state = result
                    .states
                    .get_mut(&disp.schedule.vid)
                    .ok_or_else(|| corrupt("missing disposal schedule state"))?;
                let Some(observed) = state.version_at(disp.known_at).cloned() else {
                    return Err(corrupt("disposal has no state at its reviewed prefix"));
                };
                if observed != state.version() {
                    return Err(corrupt(
                        "the reviewed asset state changed before its disposal was published",
                    ));
                }
                let (final_dep, split, amounts, elapsed_so_far) = compute_disposal_math(
                    state,
                    &schedule.spec,
                    &disp,
                    cost.unit,
                    first_idx,
                    disp_period_idx,
                )
                .map_err(|r| corrupt(r.message))?;
                let expected_legs = disposal_legs(
                    &schedule.spec,
                    source_account,
                    &disp,
                    final_dep,
                    amounts.disposed_accumulated,
                    &amounts,
                    &dimensions,
                );
                if entry.proposal.legs != expected_legs
                    || entry.proposal.effective_date != disp.disposal_date
                    || entry.proposal.extensions.len() != 1
                    || entry.proposal.base_totals.is_some()
                    || entry.proposal.pending.is_some()
                    || !entry.proposal.supersession.is_empty()
                {
                    return Err(corrupt(
                        "recorded asset disposal differs from its exact law",
                    ));
                }
                let snap = state.snapshot();
                state.snapshots.insert(vid, snap);
                if disp.fraction.is_full() {
                    state.active_cost = 0;
                    state.active_salvage = 0;
                    state.recognized = 0;
                    state.net_impairment = 0;
                    state.retired_by = Some(reference);
                    state.segment = ScheduleSegment {
                        cost: 0,
                        salvage: 0,
                        base_accum: 0,
                        base_elapsed: elapsed_so_far,
                    };
                } else {
                    let u_accum = segment_target(
                        &state.unimpaired,
                        cost.unit,
                        elapsed_so_far,
                        schedule.spec.useful_life_periods,
                        schedule.spec.rounding_law,
                    )?;
                    let u_split = split_asset_balances(
                        Amount::new(cost.unit, state.unimpaired.cost),
                        Amount::new(cost.unit, u_accum),
                        Amount::new(cost.unit, state.unimpaired.salvage),
                        disp.fraction,
                        disp.rounding_law,
                    )
                    .ok_or_else(|| corrupt("unimpaired partial split failed"))?;
                    let imp_rem = split_nonnegative_amount(
                        Amount::new(cost.unit, state.net_impairment),
                        disp.fraction,
                        disp.rounding_law,
                    )
                    .ok_or_else(|| corrupt("impairment partial split failed"))?
                    .remaining
                    .mantissa;
                    state.active_cost = split.cost.remaining.mantissa;
                    state.active_salvage = split.salvage.remaining.mantissa;
                    state.recognized = split.accumulated.remaining.mantissa;
                    state.net_impairment = imp_rem;
                    state.segment = ScheduleSegment {
                        cost: state.active_cost,
                        salvage: state.active_salvage,
                        base_accum: state.recognized,
                        base_elapsed: elapsed_so_far,
                    };
                    state.unimpaired = ScheduleSegment {
                        cost: u_split.cost.remaining.mantissa,
                        salvage: u_split.salvage.remaining.mantissa,
                        base_accum: u_split.accumulated.remaining.mantissa,
                        base_elapsed: elapsed_so_far,
                    };
                }
                state.active_events.push(vid);
                state.push_version(recorded);
            } else if entry.proposal.class == EntryClass::REVERSAL {
                if entry.proposal.supersession.len() != 1
                    || entry.proposal.supersession[0].kind != SupersessionKind::Reverses
                {
                    return Err(corrupt("disposal reversal has invalid lineage"));
                }
                let target = entry.proposal.supersession[0].target;
                let (original, _) = result
                    .entries
                    .get(&target.vid)
                    .ok_or_else(|| corrupt("disposal reversal target is absent"))?;
                if original.entry_digest != target.entry_digest
                    || !crate::post::exact_side_swap(&original.proposal, &entry.proposal)
                {
                    return Err(corrupt(
                        "disposal reversal is not its target's exact negation",
                    ));
                }
                let state = result
                    .states
                    .get_mut(&disp.schedule.vid)
                    .ok_or_else(|| corrupt("missing disposal schedule state"))?;
                if state.active_events.last() != Some(&target.vid) {
                    return Err(corrupt(
                        "disposal reversal requires reversing later asset lifecycle entries first",
                    ));
                }
                let snap = state
                    .snapshots
                    .remove(&target.vid)
                    .ok_or_else(|| corrupt("missing pre-disposal snapshot"))?;
                state.active_events.pop();
                state.restore(snap);
                state.push_version(recorded);
            } else {
                return Err(corrupt("asset disposal on an unsupported entry class"));
            }
            result.heads.insert(
                schedule.spec.acquisition.vid,
                (schedule.spec.acquisition, reference),
            );
        }
        if let Some(imp) = entry.proposal.asset_impairment().map_err(corrupt)? {
            let schedule = result
                .schedules
                .get(&imp.schedule.vid)
                .ok_or_else(|| corrupt("impairment has no earlier schedule"))?;
            if schedule.entry != imp.schedule {
                return Err(corrupt("impairment schedule digest differs"));
            }
            let source = source_leg(&result, schedule).map_err(|r| corrupt(r.message))?;
            let cost = source.amount;
            let dimensions = source.dimension_set.clone();
            if entry.proposal.class == EntryClass::ADJUSTING {
                if imp.known_at < schedule.recorded_at || imp.known_at >= recorded {
                    return Err(corrupt(
                        "impairment observation does not precede publication or its schedule",
                    ));
                }
                if !live_source(&result, schedule.spec.acquisition.vid)
                    .map_err(|r| corrupt(r.message))?
                {
                    return Err(corrupt("impairment used a reversed acquisition"));
                }
                if !entry
                    .proposal
                    .evidence
                    .iter()
                    .any(|ev| ev.document_oid == imp.memo_document)
                {
                    return Err(corrupt("impairment entry lacks its cited memo document"));
                }
                let first = period(db, book, &schedule.spec.first_period, imp.known_at)?
                    .map_err(|r| corrupt(r.message))?;
                let first_idx = period_index(book, &first)?;
                let imp_period =
                    normal_period_for_date(db, book, imp.impairment_date, imp.known_at)?
                        .map_err(|r| corrupt(r.message))?;
                let imp_period_idx = period_index(book, &imp_period)?;
                let state = result
                    .states
                    .get_mut(&imp.schedule.vid)
                    .ok_or_else(|| corrupt("missing impairment schedule state"))?;
                let Some(observed) = state.version_at(imp.known_at).cloned() else {
                    return Err(corrupt("impairment has no state at its reviewed prefix"));
                };
                if observed != state.version() {
                    return Err(corrupt(
                        "the reviewed asset state changed before its impairment was published",
                    ));
                }
                let (_, amount, _, elapsed_so_far) = compute_impairment_math(
                    state,
                    &schedule.spec,
                    &imp,
                    cost.unit,
                    first_idx,
                    imp_period_idx,
                )
                .map_err(|r| corrupt(r.message))?;
                let expected_legs = impairment_legs(&schedule.spec, &imp, amount, &dimensions);
                if entry.proposal.legs != expected_legs
                    || entry.proposal.effective_date != imp.impairment_date
                    || entry.proposal.extensions.len() != 1
                    || entry.proposal.base_totals.is_some()
                    || entry.proposal.pending.is_some()
                    || !entry.proposal.supersession.is_empty()
                {
                    return Err(corrupt(
                        "recorded asset impairment differs from its exact law",
                    ));
                }
                let snap = state.snapshot();
                state.snapshots.insert(vid, snap);
                if !imp.is_reversal {
                    state.recognized = state
                        .recognized
                        .checked_add(amount.mantissa)
                        .ok_or_else(|| corrupt("impairment recognized overflow"))?;
                    state.net_impairment = state
                        .net_impairment
                        .checked_add(amount.mantissa)
                        .ok_or_else(|| corrupt("net impairment overflow"))?;
                    state.impairment_framework = Some(imp.framework);
                    state.active_salvage =
                        state.active_salvage.min(imp.recoverable_amount.mantissa);
                } else {
                    state.recognized = state
                        .recognized
                        .checked_sub(amount.mantissa)
                        .ok_or_else(|| corrupt("impairment reversal recognized underflow"))?;
                    state.net_impairment = state
                        .net_impairment
                        .checked_sub(amount.mantissa)
                        .ok_or_else(|| corrupt("net impairment reversal underflow"))?;
                    let new_carrying = state
                        .active_cost
                        .checked_sub(state.recognized)
                        .ok_or_else(|| corrupt("carrying underflow after impairment reversal"))?;
                    state.active_salvage = state.unimpaired.salvage.min(new_carrying);
                }
                state.segment = ScheduleSegment {
                    cost: state.active_cost,
                    salvage: state.active_salvage,
                    base_accum: state.recognized,
                    base_elapsed: elapsed_so_far,
                };
                state.active_events.push(vid);
                state.push_version(recorded);
            } else if entry.proposal.class == EntryClass::REVERSAL {
                if entry.proposal.supersession.len() != 1
                    || entry.proposal.supersession[0].kind != SupersessionKind::Reverses
                {
                    return Err(corrupt("impairment reversal has invalid lineage"));
                }
                let target = entry.proposal.supersession[0].target;
                let (original, _) = result
                    .entries
                    .get(&target.vid)
                    .ok_or_else(|| corrupt("impairment reversal target is absent"))?;
                if original.entry_digest != target.entry_digest
                    || !crate::post::exact_side_swap(&original.proposal, &entry.proposal)
                {
                    return Err(corrupt(
                        "impairment reversal is not its target's exact negation",
                    ));
                }
                let state = result
                    .states
                    .get_mut(&imp.schedule.vid)
                    .ok_or_else(|| corrupt("missing impairment schedule state"))?;
                if state.active_events.last() != Some(&target.vid) {
                    return Err(corrupt(
                        "impairment reversal requires reversing later asset lifecycle entries first",
                    ));
                }
                let snap = state
                    .snapshots
                    .remove(&target.vid)
                    .ok_or_else(|| corrupt("missing pre-impairment snapshot"))?;
                state.active_events.pop();
                state.restore(snap);
                state.push_version(recorded);
            } else {
                return Err(corrupt("asset impairment on an unsupported entry class"));
            }
            result.heads.insert(
                schedule.spec.acquisition.vid,
                (schedule.spec.acquisition, reference),
            );
        }
        for link in &entry.proposal.supersession {
            let mut ancestor = link.target.vid;
            let mut seen = BTreeSet::new();
            loop {
                if !seen.insert(ancestor) {
                    return Err(corrupt("cyclic acquisition correction lineage"));
                }
                if result.heads.contains_key(&ancestor) {
                    if entry.proposal.class != EntryClass::REVERSAL
                        || link.kind != SupersessionKind::Reverses
                        || result.schedules.values().any(|schedule| {
                            schedule.spec.acquisition.vid == ancestor
                                && result.states[&schedule.entry.vid].has_standing_activity()
                        })
                    {
                        return Err(corrupt(
                            "acquisition correction stranded recognized asset cost",
                        ));
                    }
                    break;
                }
                let Some((target, _)) = result.entries.get(&ancestor) else {
                    break;
                };
                if target.proposal.class != EntryClass::REVERSAL
                    || target.proposal.supersession.len() != 1
                    || target.proposal.supersession[0].kind != SupersessionKind::Reverses
                {
                    break;
                }
                ancestor = target.proposal.supersession[0].target.vid;
            }
            result
                .corrected
                .entry(link.target.vid)
                .or_default()
                .push((vid, link.kind));
        }
        for leg in &entry.proposal.legs {
            for application in &leg.settles {
                if governed_legs.contains(&(application.target.vid, application.ordinal))
                    || result
                        .entries
                        .get(&application.target.vid)
                        .is_some_and(|(target, _)| has_basis(&target.proposal))
                {
                    return Err(corrupt(
                        "an application bypassed the asset source/charge lifecycle",
                    ));
                }
                result
                    .applied_sources
                    .insert((application.target.vid, application.ordinal));
            }
        }
        result.entries.insert(vid, (entry, recorded));
    }
    let mut expected = BTreeSet::new();
    let rows_by_id = rows
        .iter()
        .map(|row| (row.vid, row))
        .collect::<BTreeMap<_, _>>();
    for (source, (reference, last)) in &result.heads {
        let vid = source_guard_vid(book.book_id, *source);
        expected.insert(vid);
        let row = rows_by_id
            .get(&vid)
            .ok_or_else(|| corrupt("source guard is absent"))?;
        if row.labels != [label::ASSET_SCHEDULE]
            || bytes(row, property::FA_PAYLOAD, "asset source guard")?
                != guard_bytes(book.book_id, *reference, *last)?
        {
            return Err(corrupt(
                "source guard differs from immutable schedule/effect history",
            ));
        }
    }
    if rows
        .iter()
        .any(|row| row.labels.contains(&label::ASSET_SCHEDULE) && !expected.contains(&row.vid))
    {
        return Err(corrupt("source guard has no immutable schedule"));
    }
    Ok(result)
}

fn accounts<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    schedule: &StoredAssetSchedule,
    history: &History,
    at: CommitSeq,
) -> Outcome<Amount> {
    let cost = match source_leg(history, schedule) {
        Ok(value) => value.amount,
        Err(r) => return Ok(Err(r)),
    };
    let spec =
        crate::genesis::read_book_spec_at(db, at)?.ok_or_else(|| corrupt("book is absent"))?;
    if cost.unit != spec.base_unit
        || book
            .units
            .get(cost.unit)
            .is_none_or(|unit| !matches!(unit.kind, UnitKind::Currency { .. }))
    {
        return Ok(Err(invalid(
            "this profile requires an acquisition in the book's native base currency",
        )));
    }
    if let Err(r) = taken_over(history, schedule) {
        return Ok(Err(r));
    }
    let entry = &history.entries[&schedule.spec.acquisition.vid].0;
    if let Err(r) = imported_source_counts(db, entry, at)? {
        return Ok(Err(r));
    }
    let source = &entry.proposal;
    let source_account = source.legs[usize::from(schedule.spec.acquisition_ordinal)].account_ref;
    let side_label = |s: u8| if s == 0 { "debit" } else { "credit" };
    let type_label = |t: u8| AccountType(t).name().unwrap_or("unknown");
    for (slot, vid, kind, normal, needed_desc) in [
        (
            "acquisition",
            source_account,
            AccountType::ASSET.0,
            0u8,
            "debit Asset posting leaf",
        ),
        (
            "expense",
            schedule.spec.expense_account,
            AccountType::EXPENSE.0,
            0u8,
            "debit Expense posting leaf",
        ),
        (
            "accumulated",
            schedule.spec.accumulated_account,
            AccountType::ASSET.0,
            1u8,
            "credit Asset contra posting leaf",
        ),
    ] {
        let Some(row) = db.vertex_at(vid, at)? else {
            return Ok(Err(
                Refusal::unknown_account(vid, at).at("schedule_account", slot)
            ));
        };
        let account = AccountRow::decode(&row)?;
        if !row.labels.contains(&label::ACCOUNT) {
            return Ok(Err(invalid(format!(
                "the {slot} schedule account `{}` is not an Account vertex",
                account.code
            ))));
        }
        if !account.is_leaf {
            return Ok(Err(invalid(format!(
                "{slot} account `{}` ({}) is a summary account; schedule requires a native-currency {needed_desc}",
                account.code, account.name
            ))));
        }
        if account.account_type != kind || account.normal_balance != normal {
            let declared_side = side_label(account.normal_balance);
            let declared_type = type_label(account.account_type);
            let needed_side = side_label(normal);
            // Until something rests on the account, its side can be corrected.
            let correctable = account.account_type == kind
                && account.limit.is_none()
                && crate::chart::lots::policy_at(db, book, vid, at)?.is_none()
                && !history
                    .entries
                    .values()
                    .any(|(entry, _)| entry.proposal.legs.iter().any(|leg| leg.account_ref == vid));
            let fix = if correctable {
                format!(
                    "nothing is posted to `{}`, so correct its side with `fa chart side {} {needed_side}` and repeat the command",
                    account.code,
                    crate::refusal::command_word(&account.code)
                )
            } else if slot == "accumulated"
                && account.account_type == AccountType::ASSET.0
                && account.normal_balance == 0
            {
                format!(
                    "open a credit-normal contra-asset leaf with `fa chart open <account.json> --opened YYYY-MM-DD` setting \"type\": \"Asset\" and \"normal_balance\": \"credit\" (and reclassify any balance from `{}` into it), then pass that account code to --accumulated",
                    account.code
                )
            } else {
                format!(
                    "pass a native-currency {needed_desc} to --{slot} (schedule accounts must be debit Asset, debit Expense and credit Asset contra)"
                )
            };
            return Ok(Err(invalid_with_fix(
                format!(
                    "{slot} account `{}` ({}) has declared side {declared_side} ({declared_type}), but schedule requires side {needed_side} ({needed_desc})",
                    account.code, account.name
                ),
                fix,
            )));
        }
        if !matches!(account.unit_policy, UnitPolicy::AnyUnit)
            && account.unit_policy != UnitPolicy::Single(cost.unit)
        {
            return Ok(Err(invalid(format!(
                "{slot} account `{}` ({}) does not accept the book's native base currency (required for {needed_desc})",
                account.code, account.name
            ))));
        }
        if crate::chart::lots::policy_at(db, book, vid, at)?.is_some() {
            return Ok(Err(invalid(
                "asset-cost schedules cannot use quantity-lot governed accounts",
            )));
        }
    }
    let first = match period(db, book, &schedule.spec.first_period, at)? {
        Ok(p) => p,
        Err(r) => return Ok(Err(r)),
    };
    if let Err(r) = life_coverage(book, &first, schedule.spec.useful_life_periods)? {
        return Ok(Err(r));
    }
    if source.effective_date > first.end.pred().map_err(corrupt)? {
        return Ok(Err(invalid(
            "the first depreciation period cannot precede acquisition",
        )));
    }
    Ok(Ok(cost))
}

pub fn asset_schedule_proposal(
    book: &BookContext,
    principal: VId,
    spec: &AssetScheduleSpec,
    effective_date: DateDay,
    idempotency_key: &[u8],
    description: Erasable<String>,
) -> Result<EntryPayload, KernelError> {
    let mut proposal = crate::chart::schema_control_proposal(
        book,
        SCHEMA_CHANGE_ASSET_SCHEDULE,
        spec.encode().map_err(fa_model::EntryError::from)?,
        principal,
        effective_date,
        idempotency_key,
        description,
    );
    proposal.schema_minor = ASSET_CHARGE_SCHEMA_MINOR;
    proposal.canonical_bytes()?;
    Ok(proposal)
}

fn stage_guard<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    batch: &mut WriteBatch,
    book: Id128,
    source: EntryRef,
    last: EntryRef,
) -> Result<(), KernelError> {
    let vid = source_guard_vid(book, source.vid);
    let old = txn.vertex_scalar(db, vid, property::FA_PAYLOAD)?;
    let next = scalar_bytes("asset source guard", guard_bytes(book, source, last)?)?;
    if old.is_some() {
        batch.compare_and_set_vertex_property(
            vid,
            property::FA_PAYLOAD,
            old,
            next,
            WriteMismatchPolicy::AbortWrite,
        );
    } else {
        batch.create_vertex(
            vid,
            vec![label::ASSET_SCHEDULE],
            vec![(property::FA_PAYLOAD, next)],
        );
    }
    Ok(())
}

pub async fn create_asset_schedule<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    cap: &Capability,
    request: AssetScheduleRequest,
) -> Outcome<AssetScheduleRecorded> {
    let proposal = asset_schedule_proposal(
        book,
        request.principal,
        &request.spec,
        request.effective_date,
        &request.idempotency_key,
        request.description,
    )?;
    create_asset_schedule_proposal(db, cx, book, cap, proposal, request.approvals).await
}

pub async fn create_asset_schedule_proposal<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    cap: &Capability,
    proposal: EntryPayload,
    approvals: Vec<ApprovalRef>,
) -> Outcome<AssetScheduleRecorded> {
    if let Err(denial) = fa_policy::admit_read(cap, proposal.principal_ref, book.book_id)
        .and_then(|()| fa_policy::reach(cap, &Reach::whole_book(true), None))
    {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    if let Err(r) = crate::policy::current_at(db, book, cap)? {
        return Ok(Err(r));
    }
    if let Some(r) = crate::chart::admit_schema_change(db, book, proposal.principal_ref, cap)? {
        return Ok(Err(r));
    }
    let Some(ControlPayload::SchemaChange {
        kind: SCHEMA_CHANGE_ASSET_SCHEDULE,
        canonical_bytes,
    }) = &proposal.control
    else {
        return Ok(Err(invalid(
            "the reviewed proposal is not an asset schedule",
        )));
    };
    let spec = match AssetScheduleSpec::decode(canonical_bytes) {
        Ok(s) => s,
        Err(e) => return Ok(Err(invalid(e))),
    };
    let expected = asset_schedule_proposal(
        book,
        proposal.principal_ref,
        &spec,
        proposal.effective_date,
        &proposal.idempotency_key,
        proposal.description.clone(),
    )?;
    if proposal != expected {
        return Ok(Err(invalid("the reviewed schedule has altered structure")));
    }
    if let Err(r) = crate::scratch::ensure_history(db, cx).await? {
        return Ok(Err(r));
    }
    let mut txn = db.begin(&cx.txn())?;
    if let Err(r) = crate::policy::capability_witness(&txn, db, book, cap)? {
        txn.abort();
        return Ok(Err(r));
    }
    let epoch = crate::policy::epoch_witness(&txn, db)?;
    let digest = proposal.proposal_digest()?;
    let vid = entry_vid(
        book.book_id,
        &proposal.principal_ref.0.to_le_bytes(),
        &proposal.idempotency_key,
    );
    if let Err(refusal) = crate::outcome::witness_named_key(
        &txn,
        db,
        book.book_id,
        proposal.principal_ref,
        &proposal.idempotency_key,
        vid,
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Some(row) = txn.vertex(db, vid)? {
        txn.abort();
        if !crate::entry_storage::has_class_mirror(&row, proposal.class) {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        let prior = crate::entry_storage::decode_at(db, &row, db.frontier()?)?;
        let same = prior.proposal_digest == digest
            || matches!(
            (prior.proposal.semantic_digest(&book.seal_key), proposal.semantic_digest(&book.seal_key)),
            (Ok(a), Ok(b)) if a == b);
        let stored = declared_entry(&row, book.book_id, &prior)?;
        if !same
            || prior.approvals != approvals
            || stored.is_none()
            || !crate::outcome::verify_control_recorded(db, &row, &prior)?
        {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "asset schedule key already names different terms or approvals",
                "FA-INV-09",
                "retry the retained schedule proposal and approvals or choose a new key",
            )));
        }
        let stored = stored.ok_or_else(|| corrupt("recognized schedule disappeared"))?;
        return Ok(Ok(AssetScheduleRecorded {
            entry: stored.entry,
            spec: stored.spec,
            recorded_at: stored.recorded_at,
            already_recorded: true,
        }));
    }
    if let Err(refusal) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&proposal),
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let history = history(db, cx, book, txn.basis())?;
    let next = CommitSeq(
        txn.basis()
            .0
            .checked_add(1)
            .ok_or_else(|| corrupt("sequence overflow"))?,
    );
    let provisional = StoredAssetSchedule {
        entry: EntryRef {
            vid,
            entry_digest: [0; 32],
        },
        spec: spec.clone(),
        recorded_at: next,
    };
    let legs = provisional.governed_legs();
    if history.schedules.values().any(|stored| {
        stored.spec.name == spec.name || stored.governed_legs().iter().any(|leg| legs.contains(leg))
    }) {
        txn.abort();
        return Ok(Err(invalid(
            "schedule names and acquisition legs have immutable unique terms",
        )));
    }
    if let Err(r) = accounts(db, book, &provisional, &history, txn.basis())? {
        txn.abort();
        return Ok(Err(r));
    }
    if !match live_source(&history, spec.acquisition.vid) {
        Ok(v) => v,
        Err(r) => {
            txn.abort();
            return Ok(Err(r));
        }
    } {
        txn.abort();
        return Ok(Err(invalid(
            "a reversed acquisition cannot start an asset schedule",
        )));
    }
    let key = fa_policy::sod::control_key("SchemaControl", None, "ChartInstall");
    if let Err(r) = crate::policy::authorize_approvals(
        &txn,
        db,
        book,
        &approvals,
        &digest,
        epoch,
        &key,
        0,
        fa_policy::Party::for_capability(proposal.principal_ref, cap),
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    let entry = proposal.seal(approvals, None)?;
    let entry_ref = EntryRef {
        vid,
        entry_digest: entry.entry_digest,
    };
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(vid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_control(&mut batch, &entry, vid)?;
    stage_guard(
        &txn,
        db,
        &mut batch,
        book.book_id,
        spec.acquisition,
        entry_ref,
    )?;
    txn.write(db, batch)?;
    if let Err(r) = crate::post::check_aggregate_basis(txn.basis(), db.frontier()?) {
        txn.abort();
        return Ok(Err(r));
    }
    if let Err(d) = fa_policy::current(cap, db.frontier()?) {
        txn.abort();
        return Ok(Err(crate::policy::refusal(&d)));
    }
    match txn.commit(db, &cx.commit()).await {
        Ok(recorded_at) => Ok(Ok(AssetScheduleRecorded {
            entry: entry_ref,
            spec,
            recorded_at,
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                detail,
                "FG-LAW-FCW-01",
                "review the schedule against current acquisition history",
            )))
        }
        Err(e) => Err(e.into()),
    }
}

fn authorized_history<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    cap: &Capability,
    at: CommitSeq,
) -> Outcome<History> {
    if let Err(r) = crate::policy::admit_reads(db, book, cap.holder(), cap)? {
        return Ok(Err(r));
    }
    let mut reach = Reach::whole_book(true);
    reach.observes = fa_policy::Observes::At(at);
    if let Err(denial) = fa_policy::reach(cap, &reach, None) {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    if at > db.frontier()? {
        return Ok(Err(invalid("the selected prefix is in the future")));
    }
    Ok(Ok(history(db, cx, book, at)?))
}

pub fn asset_schedules<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    cap: &Capability,
    at: CommitSeq,
) -> Outcome<Vec<StoredAssetSchedule>> {
    let history = match authorized_history(db, cx, book, cap, at)? {
        Ok(history) => history,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut schedules = history.schedules.into_values().collect::<Vec<_>>();
    schedules.sort_by(|a, b| a.spec.name.cmp(&b.spec.name));
    Ok(Ok(schedules))
}

/// Reconstruct the asset register once at an explicit recorded prefix under
/// current whole-book Read authority. Posting authority is neither requested
/// nor inferred. Terms, cost and all recognition effects come from that same
/// immutable prefix; later reversals cannot change a historical row.
pub fn asset_register<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    cap: &Capability,
    at: CommitSeq,
) -> Outcome<AssetRegister> {
    let history = match authorized_history(db, cx, book, cap, at)? {
        Ok(history) => history,
        Err(refusal) => return Ok(Err(refusal)),
    };
    Ok(Ok(register_of(cx, &history, at)?))
}

/// The asset register `history` holds at `at`.
fn register_of(
    cx: &PurposeContexts,
    history: &History,
    at: CommitSeq,
) -> Result<AssetRegister, KernelError> {
    let mut rows = Vec::with_capacity(history.schedules.len());
    for schedule in history.schedules.values() {
        cx.query()
            .checkpoint()
            .map_err(WriteTxnError::Interrupted)?;
        let original_cost = source_leg(history, schedule)
            .map_err(|refusal| corrupt(refusal.message))?
            .amount;
        let source_live = live_source(history, schedule.spec.acquisition.vid)
            .map_err(|refusal| corrupt(refusal.message))?;
        let state = history
            .states
            .get(&schedule.entry.vid)
            .ok_or_else(|| corrupt("asset register schedule has no recognition state"))?;
        // Reversing the acquisition entry also takes back what it brought.
        let recognized = Amount::new(
            original_cost.unit,
            if source_live { state.recognized } else { 0 },
        );
        let active_cost = Amount::new(original_cost.unit, state.active_cost);
        let active_salvage = Amount::new(original_cost.unit, state.active_salvage);
        let (carrying_amount, remaining_depreciable) = if !source_live {
            if state.has_standing_activity() {
                return Err(corrupt(
                    "a reversed acquisition retains recognized asset cost",
                ));
            }
            (
                Amount::new(original_cost.unit, 0),
                Amount::new(original_cost.unit, 0),
            )
        } else if state.retired_by.is_some() {
            (
                Amount::new(original_cost.unit, 0),
                Amount::new(original_cost.unit, 0),
            )
        } else {
            let carrying = active_cost.checked_sub(recognized).map_err(corrupt)?;
            let remaining = active_cost
                .checked_sub(active_salvage)
                .and_then(|basis| basis.checked_sub(recognized))
                .map_err(corrupt)?;
            if carrying.mantissa < active_salvage.mantissa || remaining.mantissa < 0 {
                return Err(corrupt(
                    "asset register recognition exceeds depreciable cost",
                ));
            }
            (carrying, remaining)
        };
        rows.push(AssetRegisterRow {
            schedule: schedule.clone(),
            original_cost,
            source_live,
            recognized,
            carrying_amount,
            remaining_depreciable,
            covered_through: state.covered_through.clone(),
        });
    }
    rows.sort_by(|a, b| a.schedule.spec.name.cmp(&b.schedule.spec.name));
    Ok(AssetRegister { known_at: at, rows })
}

/// The names of the asset schedules at `at` that still need `account` to be a
/// posting leaf (fa-udh9): its expense, asset and accumulated-depreciation
/// accounts, until the asset is retired or its acquisition reversed.
/// Depreciation posts to the expense account and the disposal to the other
/// two, and preparing a disposal or an impairment checks all three, so a
/// fully depreciated asset still holds its expense account. Names are in
/// schedule-name order.
pub(crate) fn live_schedules_posting_to<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    at: CommitSeq,
    account: VId,
) -> Result<Vec<String>, KernelError> {
    let history = history(db, cx, book, at)?;
    let register = register_of(cx, &history, at)?;
    let mut names = Vec::new();
    for row in &register.rows {
        let retired = !row.source_live
            || history
                .states
                .get(&row.schedule.entry.vid)
                .is_some_and(|state| state.retired_by.is_some());
        if retired {
            continue;
        }
        let spec = &row.schedule.spec;
        let asset = source_leg(&history, &row.schedule)
            .map_err(|refusal| corrupt(refusal.message))?
            .account_ref;
        if asset == account
            || spec.accumulated_account == account
            || spec.expense_account == account
        {
            names.push(spec.name.clone());
        }
    }
    Ok(names)
}

fn derive<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    basis: AssetChargeBasis,
) -> Outcome<PreparedAssetCharge> {
    let history = history(db, cx, book, basis.known_at)?;
    let selected = match period(db, book, &basis.through_period, basis.known_at)? {
        Ok(p) => p,
        Err(r) => return Ok(Err(r)),
    };
    derive_in_period(db, book, &history, &selected, basis)
}

fn derive_in_period<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    history: &History,
    selected: &PeriodRow,
    basis: AssetChargeBasis,
) -> Outcome<PreparedAssetCharge> {
    let Some(schedule) = history.schedules.get(&basis.schedule.vid).cloned() else {
        return Ok(Err(invalid(
            "the schedule was absent at the selected prefix",
        )));
    };
    if schedule.entry != basis.schedule {
        return Ok(Err(invalid("schedule digest differs")));
    }
    let cost = match accounts(db, book, &schedule, history, basis.known_at)? {
        Ok(value) => value,
        Err(r) => return Ok(Err(r)),
    };
    if !match live_source(history, schedule.spec.acquisition.vid) {
        Ok(v) => v,
        Err(r) => return Ok(Err(r)),
    } {
        return Ok(Err(invalid(
            "the acquisition is reversed; its schedule cannot charge",
        )));
    }
    let first = match period(db, book, &schedule.spec.first_period, basis.known_at)? {
        Ok(p) => p,
        Err(r) => return Ok(Err(r)),
    };
    let selected_index = period_index(book, selected)?;
    let elapsed = match u32::try_from(selected_index - period_index(book, &first)? + 1) {
        Ok(v) => v,
        Err(e) => return Ok(Err(invalid(e))),
    };
    if elapsed == 0 {
        return Ok(Err(invalid(
            "the through-period precedes the first scheduled period",
        )));
    }
    let state = &history.states[&schedule.entry.vid];
    if let Some(retired) = state.retired_by {
        return Ok(Err(asset_lifecycle(
            format!(
                "asset schedule `{}` was retired by disposal {:032x}; later depreciation is refused (reverse the disposal to reopen)",
                schedule.spec.name, retired.vid.0
            ),
            format!(
                "reverse disposal {:032x} with `fa reverse {:032x} --reason DataEntryError` to reopen `{}` for depreciation",
                retired.vid.0, retired.vid.0, schedule.spec.name
            ),
        )));
    }
    if state.high_water.is_some_and(|high| selected_index < high) {
        return Ok(Err(invalid(
            "the through-period precedes previously recognized coverage, including reversed charges",
        )));
    }
    let target_mantissa = segment_target(
        &state.segment,
        cost.unit,
        elapsed,
        schedule.spec.useful_life_periods,
        schedule.spec.rounding_law,
    )?;
    let target = Amount::new(cost.unit, target_mantissa);
    let recognized = Amount::new(cost.unit, state.recognized);
    let delta = target
        .checked_sub(recognized)
        .map_err(|e| corrupt(e.to_string()))?;
    if delta.mantissa < 0 {
        return Ok(Err(invalid(
            "the cumulative target is below the already recognized cost",
        )));
    }
    let source = match source_leg(history, &schedule) {
        Ok(value) => value,
        Err(r) => return Ok(Err(r)),
    };
    let legs = charge_legs(&schedule.spec, delta, &source.dimension_set);
    Ok(Ok(PreparedAssetCharge {
        basis,
        schedule,
        cost: Amount::new(cost.unit, state.active_cost),
        target,
        recognized,
        delta,
        effective_date: selected.end.pred().map_err(corrupt)?,
        legs,
        high_water: state.high_water,
    }))
}

/// Discover charges without accepting evidence, constructing a posting intent
/// or publishing a close task. All schedules share the same admitted history.
pub fn period_asset_charges<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    through_period: PeriodRef,
    at: CommitSeq,
) -> Outcome<PeriodAssetCharges> {
    let history = match authorized_history(db, cx, book, capability, at)? {
        Ok(history) => history,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let selected = match period(db, book, &through_period, at)? {
        Ok(period) => period,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let selected_index = period_index(book, &selected)?;
    let mut charges = Vec::new();
    for schedule in history.schedules.values() {
        cx.query()
            .checkpoint()
            .map_err(WriteTxnError::Interrupted)?;
        let state = history
            .states
            .get(&schedule.entry.vid)
            .ok_or_else(|| corrupt("asset schedule has no recognition state"))?;
        if state.retired_by.is_some() {
            continue;
        }
        let first = match period(db, book, &schedule.spec.first_period, at)? {
            Ok(period) => period,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if selected_index < period_index(book, &first)?
            || state.high_water.is_some_and(|high| selected_index < high)
        {
            continue;
        }
        match live_source(&history, schedule.spec.acquisition.vid) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(refusal) => return Ok(Err(refusal)),
        }
        let basis = AssetChargeBasis {
            schedule: schedule.entry,
            through_period: through_period.clone(),
            known_at: at,
        };
        match derive_in_period(db, book, &history, &selected, basis)? {
            Ok(charge) if !charge.is_noop() => charges.push(charge),
            Ok(_) => {}
            Err(refusal) => return Ok(Err(refusal)),
        }
    }
    charges.sort_by(|a, b| a.schedule.spec.name.cmp(&b.schedule.spec.name));
    Ok(Ok(PeriodAssetCharges {
        known_at: at,
        effective_date: selected.end.pred().map_err(corrupt)?,
        charges,
    }))
}

pub fn prepare_asset_charge<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    cap: &Capability,
    request: &AssetChargeRequest,
    template: &EntryPayload,
) -> Outcome<PreparedAssetCharge> {
    if let Err(r) = authorize(db, book, cap)? {
        return Ok(Err(r));
    }
    if let Err(r) = empty_template(template) {
        return Ok(Err(r));
    }
    if template.book_id != book.book_id || template.principal_ref != cap.holder() {
        return Ok(Err(invalid(
            "the template must belong to the acting principal and this book",
        )));
    }
    let head = db.frontier()?;
    let vid = entry_vid(
        book.book_id,
        &template.principal_ref.0.to_le_bytes(),
        &template.idempotency_key,
    );
    let at = match crate::post::read_entry_at(db, vid, head)? {
        Some((entry, _)) => {
            let prior = entry.proposal.asset_charge_basis().map_err(corrupt)?;
            let Some(prior) = prior.filter(|prior| {
                entry.proposal.class == EntryClass::ADJUSTING
                    && prior.schedule == request.schedule
                    && prior.through_period == request.through_period
            }) else {
                return Ok(Err(Refusal::new(
                    code::IDEMPOTENCY_CONFLICT,
                    exit::CONFLICT,
                    "asset charge key already names another intent or period",
                    "FA-INV-09",
                    "retry the original schedule and period or use a new key",
                )));
            };
            prior.known_at
        }
        None => head,
    };
    let prepared = match derive(
        db,
        cx,
        book,
        AssetChargeBasis {
            schedule: request.schedule,
            through_period: request.through_period.clone(),
            known_at: at,
        },
    )? {
        Ok(p) => p,
        Err(r) => return Ok(Err(r)),
    };
    if prepared.schedule.spec.kind != request.kind {
        return Ok(Err(invalid(
            "Depreciate/Amortize must match the schedule's declared kind",
        )));
    }
    if template.effective_date != prepared.effective_date
        || template.effective_period.as_ref() != Some(&request.through_period)
    {
        return Ok(Err(invalid(
            "the template must name the charge period and its last included day",
        )));
    }
    Ok(Ok(prepared))
}

/// Request to prepare a fixed-asset disposal (full, partial, scrap, or trade-in; `fa-r8zg.40`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetDisposalRequest {
    pub schedule: EntryRef,
    pub kind: AssetDisposalKind,
    pub disposal_date: DateDay,
    pub final_period: FinalPeriodConvention,
    pub fraction: AssetFraction,
    pub proceeds: Amount,
    pub proceeds_account: Option<VId>,
    pub gain_loss_account: VId,
    pub rounding_law: RoundingLaw,
    pub replacement_asset_account: Option<VId>,
}

/// Verified, source-bound fixed-asset disposal ready to fill an Adjusting proposal (`fa-r8zg.40`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedAssetDisposal {
    spec: AssetDisposalSpec,
    schedule: StoredAssetSchedule,
    final_depreciation: Amount,
    split: AssetBalanceSplit,
    amounts: AssetDisposalAmounts,
    legs: Vec<LegPayload>,
}

impl PreparedAssetDisposal {
    pub fn spec(&self) -> &AssetDisposalSpec {
        &self.spec
    }
    pub fn schedule(&self) -> &StoredAssetSchedule {
        &self.schedule
    }
    pub fn final_depreciation(&self) -> Amount {
        self.final_depreciation
    }
    pub fn split(&self) -> AssetBalanceSplit {
        self.split
    }
    pub fn amounts(&self) -> AssetDisposalAmounts {
        self.amounts
    }
    pub fn legs(&self) -> &[LegPayload] {
        &self.legs
    }

    pub fn proposal(&self, mut template: EntryPayload) -> Result<EntryPayload, Refusal> {
        empty_template(&template)?;
        if template.effective_date != self.spec.disposal_date {
            return Err(invalid(
                "the disposal entry effective_date must equal the declared disposal_date",
            ));
        }
        template.legs = self.legs.clone();
        template.unit_totals = EntryPayload::fold_unit_totals(&template.legs).map_err(invalid)?;
        template.set_asset_disposal(&self.spec).map_err(invalid)?;
        template.validate().map_err(invalid)?;
        Ok(template)
    }
}

/// Request to prepare a fixed-asset impairment or IFRS impairment reversal (`fa-r8zg.40`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetImpairmentRequest {
    pub schedule: EntryRef,
    pub impairment_date: DateDay,
    pub framework: ReportingFramework,
    pub recoverable_amount: Amount,
    pub impairment_loss_account: VId,
    pub is_reversal: bool,
    pub memo_document: Oid,
}

/// Verified, source-bound fixed-asset impairment or IFRS reversal (`fa-r8zg.40`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedAssetImpairment {
    spec: AssetImpairmentSpec,
    schedule: StoredAssetSchedule,
    carrying_before: Amount,
    carrying_after: Amount,
    unimpaired_carrying_cap: Option<Amount>,
    amount: Amount,
    legs: Vec<LegPayload>,
}

impl PreparedAssetImpairment {
    pub fn spec(&self) -> &AssetImpairmentSpec {
        &self.spec
    }
    pub fn schedule(&self) -> &StoredAssetSchedule {
        &self.schedule
    }
    pub fn carrying_before(&self) -> Amount {
        self.carrying_before
    }
    pub fn carrying_after(&self) -> Amount {
        self.carrying_after
    }
    pub fn unimpaired_carrying_cap(&self) -> Option<Amount> {
        self.unimpaired_carrying_cap
    }
    pub fn amount(&self) -> Amount {
        self.amount
    }
    pub fn legs(&self) -> &[LegPayload] {
        &self.legs
    }

    pub fn proposal(&self, mut template: EntryPayload) -> Result<EntryPayload, Refusal> {
        empty_template(&template)?;
        if template.effective_date != self.spec.impairment_date {
            return Err(invalid(
                "the impairment entry effective_date must equal the declared impairment_date",
            ));
        }
        if !template
            .evidence
            .iter()
            .any(|ev| ev.document_oid == self.spec.memo_document)
        {
            return Err(invalid(
                "impairment entries must cite their memo_document in proposal.evidence",
            ));
        }
        template.legs = self.legs.clone();
        template.unit_totals = EntryPayload::fold_unit_totals(&template.legs).map_err(invalid)?;
        template.set_asset_impairment(&self.spec).map_err(invalid)?;
        template.validate().map_err(invalid)?;
        Ok(template)
    }
}

fn check_leaf_account<V: Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
    unit: UnitId,
    slot: &str,
    at: CommitSeq,
) -> Outcome<AccountRow> {
    let Some(row) = db.vertex_at(vid, at)? else {
        return Ok(Err(invalid_with_fix(
            format!("the {slot} account ({:032x}) is absent", vid.0),
            "run `fa chart list --json` to select an active native-currency leaf account",
        )));
    };
    let acc = AccountRow::decode(&row)?;
    if !row.labels.contains(&label::ACCOUNT) || !acc.is_leaf {
        return Ok(Err(invalid_with_fix(
            format!(
                "{slot} account `{}` ({}) must be a posting leaf account",
                acc.code, acc.name
            ),
            "run `fa chart list --json` and pass a leaf posting account, or open one with `fa chart open <account.json> --opened YYYY-MM-DD`",
        )));
    }
    if !matches!(acc.unit_policy, UnitPolicy::AnyUnit)
        && acc.unit_policy != UnitPolicy::Single(unit)
    {
        return Ok(Err(invalid_with_fix(
            format!(
                "{slot} account `{}` ({}) does not accept the schedule's native currency",
                acc.code, acc.name
            ),
            "run `fa chart list --json` and pass a leaf account whose unit policy admits the book's native currency",
        )));
    }
    Ok(Ok(acc))
}

fn derive_disposal<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    spec: AssetDisposalSpec,
) -> Outcome<PreparedAssetDisposal> {
    match spec.encode() {
        Err(e) => return Ok(Err(invalid(format!("invalid disposal spec: {e}")))),
        Ok(b) => {
            if let Err(e) = AssetDisposalSpec::decode(&b) {
                return Ok(Err(invalid(format!("invalid disposal spec: {e}"))));
            }
        }
    }
    let history = history(db, cx, book, spec.known_at)?;
    let Some(schedule) = history.schedules.get(&spec.schedule.vid).cloned() else {
        return Ok(Err(invalid(
            "the schedule was absent at the selected prefix",
        )));
    };
    if schedule.entry != spec.schedule {
        return Ok(Err(invalid("schedule digest differs")));
    }
    let cost = match accounts(db, book, &schedule, &history, spec.known_at)? {
        Ok(c) => c,
        Err(r) => return Ok(Err(r)),
    };
    if !match live_source(&history, schedule.spec.acquisition.vid) {
        Ok(v) => v,
        Err(r) => return Ok(Err(r)),
    } {
        return Ok(Err(invalid(
            "the acquisition is reversed; its schedule cannot be disposed",
        )));
    }
    let source = match source_leg(&history, &schedule) {
        Ok(l) => l,
        Err(r) => return Ok(Err(r)),
    };
    let source_entry = &history.entries[&schedule.spec.acquisition.vid].0.proposal;
    if spec.disposal_date < source_entry.effective_date {
        return Ok(Err(invalid(
            "disposal date cannot precede the acquisition effective date",
        )));
    }
    let first = match period(db, book, &schedule.spec.first_period, spec.known_at)? {
        Ok(p) => p,
        Err(r) => return Ok(Err(r)),
    };
    let first_idx = period_index(book, &first)?;
    let disp_period = match normal_period_for_date(db, book, spec.disposal_date, spec.known_at)? {
        Ok(p) => p,
        Err(r) => return Ok(Err(r)),
    };
    let disp_period_idx = period_index(book, &disp_period)?;
    if disp_period_idx < first_idx {
        return Ok(Err(invalid(
            "disposal period cannot precede the schedule's first period",
        )));
    }
    if let Err(r) = check_leaf_account(
        db,
        spec.gain_loss_account,
        cost.unit,
        "gain/loss",
        spec.known_at,
    )? {
        return Ok(Err(r));
    }
    if let Some(p_acc) = spec.proceeds_account
        && let Err(r) = check_leaf_account(db, p_acc, cost.unit, "proceeds", spec.known_at)?
    {
        return Ok(Err(r));
    }
    if let Some(r_acc) = spec.replacement_asset_account
        && let Err(r) =
            check_leaf_account(db, r_acc, cost.unit, "replacement asset", spec.known_at)?
    {
        return Ok(Err(r));
    }
    let state = &history.states[&schedule.entry.vid];
    let (final_dep, split, amounts, _) = match compute_disposal_math(
        state,
        &schedule.spec,
        &spec,
        cost.unit,
        first_idx,
        disp_period_idx,
    ) {
        Ok(v) => v,
        Err(r) => return Ok(Err(r)),
    };
    let legs = disposal_legs(
        &schedule.spec,
        source.account_ref,
        &spec,
        final_dep,
        amounts.disposed_accumulated,
        &amounts,
        &source.dimension_set,
    );
    Ok(Ok(PreparedAssetDisposal {
        spec,
        schedule,
        final_depreciation: final_dep,
        split,
        amounts,
        legs,
    }))
}

pub fn prepare_asset_disposal<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    cap: &Capability,
    request: &AssetDisposalRequest,
    template: &EntryPayload,
) -> Outcome<PreparedAssetDisposal> {
    if let Err(r) = authorize(db, book, cap)? {
        return Ok(Err(r));
    }
    if let Err(r) = empty_template(template) {
        return Ok(Err(r));
    }
    if template.book_id != book.book_id || template.principal_ref != cap.holder() {
        return Ok(Err(invalid(
            "the template must belong to the acting principal and this book",
        )));
    }
    if template.effective_date != request.disposal_date {
        return Ok(Err(invalid(
            "the template effective_date must equal the declared disposal_date",
        )));
    }
    let head = db.frontier()?;
    let spec = AssetDisposalSpec {
        schedule: request.schedule,
        kind: request.kind,
        disposal_date: request.disposal_date,
        final_period: request.final_period,
        fraction: request.fraction,
        proceeds: request.proceeds,
        proceeds_account: request.proceeds_account,
        gain_loss_account: request.gain_loss_account,
        rounding_law: request.rounding_law,
        replacement_asset_account: request.replacement_asset_account,
        known_at: head,
    };
    derive_disposal(db, cx, book, spec)
}

fn derive_impairment<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    spec: AssetImpairmentSpec,
) -> Outcome<PreparedAssetImpairment> {
    if spec.is_reversal && !spec.framework.allows_impairment_reversal() {
        return Ok(Err(asset_lifecycle(
            "impairment reversals are prohibited under US GAAP; only IFRS permits reversal up to unimpaired carrying amount",
            "under US GAAP an impairment loss is permanent; to correct an erroneous impairment entry use `fa reverse <vid> --reason DataEntryError`, or under IFRS record with `--framework ifrs --reversal`",
        )));
    }
    match spec.encode() {
        Err(e) => return Ok(Err(invalid(format!("invalid impairment spec: {e}")))),
        Ok(b) => {
            if let Err(e) = AssetImpairmentSpec::decode(&b) {
                return Ok(Err(invalid(format!("invalid impairment spec: {e}"))));
            }
        }
    }
    let history = history(db, cx, book, spec.known_at)?;
    let Some(schedule) = history.schedules.get(&spec.schedule.vid).cloned() else {
        return Ok(Err(invalid(
            "the schedule was absent at the selected prefix",
        )));
    };
    if schedule.entry != spec.schedule {
        return Ok(Err(invalid("schedule digest differs")));
    }
    let cost = match accounts(db, book, &schedule, &history, spec.known_at)? {
        Ok(c) => c,
        Err(r) => return Ok(Err(r)),
    };
    if !match live_source(&history, schedule.spec.acquisition.vid) {
        Ok(v) => v,
        Err(r) => return Ok(Err(r)),
    } {
        return Ok(Err(invalid(
            "the acquisition is reversed; its schedule cannot be impaired",
        )));
    }
    let source = match source_leg(&history, &schedule) {
        Ok(l) => l,
        Err(r) => return Ok(Err(r)),
    };
    let source_entry = &history.entries[&schedule.spec.acquisition.vid].0.proposal;
    if spec.impairment_date < source_entry.effective_date {
        return Ok(Err(invalid(
            "impairment date cannot precede the acquisition effective date",
        )));
    }
    let first = match period(db, book, &schedule.spec.first_period, spec.known_at)? {
        Ok(p) => p,
        Err(r) => return Ok(Err(r)),
    };
    let first_idx = period_index(book, &first)?;
    let imp_period = match normal_period_for_date(db, book, spec.impairment_date, spec.known_at)? {
        Ok(p) => p,
        Err(r) => return Ok(Err(r)),
    };
    let imp_period_idx = period_index(book, &imp_period)?;
    if imp_period_idx < first_idx {
        return Ok(Err(invalid(
            "impairment period cannot precede the schedule's first period",
        )));
    }
    if let Err(r) = check_leaf_account(
        db,
        spec.impairment_loss_account,
        cost.unit,
        "impairment loss/recovery",
        spec.known_at,
    )? {
        return Ok(Err(r));
    }
    let state = &history.states[&schedule.entry.vid];
    let (carrying_before, amount, unimpaired_cap, _) = match compute_impairment_math(
        state,
        &schedule.spec,
        &spec,
        cost.unit,
        first_idx,
        imp_period_idx,
    ) {
        Ok(v) => v,
        Err(r) => return Ok(Err(r)),
    };
    let carrying_after = if spec.is_reversal {
        Amount::new(
            cost.unit,
            carrying_before
                .mantissa
                .checked_add(amount.mantissa)
                .ok_or_else(|| corrupt("carrying after reversal overflow"))?,
        )
    } else {
        Amount::new(
            cost.unit,
            carrying_before
                .mantissa
                .checked_sub(amount.mantissa)
                .ok_or_else(|| corrupt("carrying after impairment underflow"))?,
        )
    };
    let legs = impairment_legs(&schedule.spec, &spec, amount, &source.dimension_set);
    Ok(Ok(PreparedAssetImpairment {
        spec,
        schedule,
        carrying_before,
        carrying_after,
        unimpaired_carrying_cap: unimpaired_cap,
        amount,
        legs,
    }))
}

pub fn prepare_asset_impairment<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    cap: &Capability,
    request: &AssetImpairmentRequest,
    template: &EntryPayload,
) -> Outcome<PreparedAssetImpairment> {
    if let Err(r) = authorize(db, book, cap)? {
        return Ok(Err(r));
    }
    if let Err(r) = empty_template(template) {
        return Ok(Err(r));
    }
    if template.book_id != book.book_id || template.principal_ref != cap.holder() {
        return Ok(Err(invalid(
            "the template must belong to the acting principal and this book",
        )));
    }
    if template.effective_date != request.impairment_date {
        return Ok(Err(invalid(
            "the template effective_date must equal the declared impairment_date",
        )));
    }
    if !template
        .evidence
        .iter()
        .any(|ev| ev.document_oid == request.memo_document)
    {
        return Ok(Err(invalid(
            "impairment entries must cite their memo_document in template.evidence",
        )));
    }
    let head = db.frontier()?;
    let spec = AssetImpairmentSpec {
        schedule: request.schedule,
        impairment_date: request.impairment_date,
        framework: request.framework,
        recoverable_amount: request.recoverable_amount,
        impairment_loss_account: request.impairment_loss_account,
        is_reversal: request.is_reversal,
        memo_document: request.memo_document,
        known_at: head,
    };
    derive_impairment(db, cx, book, spec)
}

/// Detailed lifecycle state of one scheduled asset for register-to-ledger tie-out (`fa-r8zg.40`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetScheduleReconciliationRow {
    pub schedule: StoredAssetSchedule,
    pub cost_account: VId,
    pub accumulated_account: VId,
    pub original_cost: Amount,
    pub active_cost: Amount,
    pub active_salvage: Amount,
    pub accumulated: Amount,
    pub carrying_amount: Amount,
    pub net_impairment: Amount,
    pub impairment_framework: Option<ReportingFramework>,
    pub retired_by: Option<EntryRef>,
}

/// Account-level tie-out between the asset register and the general ledger (`fa-r8zg.40`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetAccountTieRow {
    pub account_vid: VId,
    pub account_code: String,
    pub account_name: String,
    pub is_accumulated_contra: bool,
    pub register_balance: Amount,
    pub ledger_balance: Amount,
    pub difference: Amount,
}

/// Non-scheduled fixed asset account (e.g. Land) carried on the ledger with no schedule (`fa-r8zg.40`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnscheduledAssetAccount {
    pub account_vid: VId,
    pub account_code: String,
    pub account_name: String,
    pub status: &'static str,
    pub ledger_balance: Amount,
}

/// Difference between the asset register and a governed ledger account (`fa-r8zg.40`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetRegisterDifference {
    pub account_vid: VId,
    pub account_code: String,
    pub is_accumulated_contra: bool,
    pub register_balance: Amount,
    pub ledger_balance: Amount,
    pub difference: Amount,
    pub detail: String,
    /// Legs that credit this account in the entry that brought a scheduled
    /// asset, although no schedule names them ([`unnamed_credits`]).
    pub unnamed_credits: Vec<(VId, u16)>,
}

/// Complete register-to-ledger asset reconciliation (`fa verify assets`, `fa-r8zg.40`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetRegisterReconciliation {
    pub known_at: CommitSeq,
    pub unit: UnitId,
    pub schedules: Vec<AssetScheduleReconciliationRow>,
    pub account_ties: Vec<AssetAccountTieRow>,
    pub unscheduled_assets: Vec<UnscheduledAssetAccount>,
    pub differences: Vec<AssetRegisterDifference>,
    pub total_scheduled_cost: Amount,
    pub total_scheduled_accumulated: Amount,
    pub total_unscheduled_cost: Amount,
    pub total_ledger_scheduled_cost: Amount,
    pub total_ledger_scheduled_accumulated: Amount,
}

impl AssetRegisterReconciliation {
    #[must_use]
    pub fn tied(&self) -> bool {
        self.differences.is_empty()
    }
}

/// Reconcile the fixed-asset register against actual general-ledger balances on
/// every scheduled cost and accumulated-depreciation account, listing
/// non-scheduled asset accounts (such as Land) explicitly as `"not scheduled"`
/// without causing a false difference (`fa-r8zg.40`).
pub fn reconcile_asset_register<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    cap: &Capability,
    at: CommitSeq,
) -> Outcome<AssetRegisterReconciliation> {
    let history = match authorized_history(db, cx, book, cap, at)? {
        Ok(h) => h,
        Err(r) => return Ok(Err(r)),
    };
    let spec =
        crate::genesis::read_book_spec_at(db, at)?.ok_or_else(|| corrupt("book is absent"))?;
    let unit = spec.base_unit;

    // Every account of the chart at `at`. A posting account that became a
    // summary keeps its amounts; any other summary has none and drops out below.
    let mut accounts_by_vid: BTreeMap<VId, AccountRow> = BTreeMap::new();
    for row in crate::op_witness::vertices_at(db, at)? {
        if row.labels.contains(&label::ACCOUNT) {
            accounts_by_vid.insert(row.vid, AccountRow::decode(&row)?);
        }
    }

    // Fold exact native-unit ledger balances across all committed monetary entries <= at.
    // Pending holds do not post; Resolution entries DO post their legs (even though they
    // carry `pending: Some(resolution_of)`). Migration chunks count only when visible_at.
    // Debit-normal accounts store (debits - credits); credit-normal contra accounts store (credits - debits).
    let mut migration_cache = BTreeMap::new();
    let mut ledger_net_debit: BTreeMap<VId, i128> = BTreeMap::new();
    for (entry, _) in history.entries.values() {
        if entry.proposal.class == EntryClass::PENDING
            || entry.proposal.class.is_control()
            || entry.proposal.control.is_some()
        {
            continue;
        }
        if entry.proposal.class == EntryClass::MIGRATION
            && !crate::migration::visible_at(db, entry, at, &mut migration_cache)?
        {
            continue;
        }
        for leg in &entry.proposal.legs {
            if leg.amount.unit != unit {
                continue;
            }
            let signed = match leg.side {
                Side::Debit => leg.amount.mantissa,
                Side::Credit => leg
                    .amount
                    .mantissa
                    .checked_neg()
                    .ok_or_else(|| corrupt("ledger balance fold overflow"))?,
            };
            let cell = ledger_net_debit.entry(leg.account_ref).or_insert(0);
            *cell = cell
                .checked_add(signed)
                .ok_or_else(|| corrupt("ledger balance sum overflow"))?;
        }
    }

    let mut schedules = Vec::with_capacity(history.schedules.len());
    let mut reg_cost_by_acc: BTreeMap<VId, i128> = BTreeMap::new();
    let mut reg_accum_by_acc: BTreeMap<VId, i128> = BTreeMap::new();
    let mut governed_cost_accounts: BTreeSet<VId> = BTreeSet::new();
    let mut governed_accum_accounts: BTreeSet<VId> = BTreeSet::new();
    let mut total_scheduled_cost = 0i128;
    let mut total_scheduled_accumulated = 0i128;

    for schedule in history.schedules.values() {
        let source = source_leg(&history, schedule).map_err(|r| corrupt(r.message))?;
        let state = &history.states[&schedule.entry.vid];
        let live =
            live_source(&history, schedule.spec.acquisition.vid).map_err(|r| corrupt(r.message))?;
        let active_cost = if live { state.active_cost } else { 0 };
        let accumulated = if live { state.recognized } else { 0 };
        let carrying = active_cost
            .checked_sub(accumulated)
            .ok_or_else(|| corrupt("reconcile carrying underflow"))?;

        governed_cost_accounts.insert(source.account_ref);
        governed_accum_accounts.insert(schedule.spec.accumulated_account);
        let c_entry = reg_cost_by_acc.entry(source.account_ref).or_insert(0);
        *c_entry = c_entry
            .checked_add(active_cost)
            .ok_or_else(|| corrupt("register cost total overflow"))?;
        let a_entry = reg_accum_by_acc
            .entry(schedule.spec.accumulated_account)
            .or_insert(0);
        *a_entry = a_entry
            .checked_add(accumulated)
            .ok_or_else(|| corrupt("register accum total overflow"))?;
        total_scheduled_cost = total_scheduled_cost
            .checked_add(active_cost)
            .ok_or_else(|| corrupt("total scheduled cost overflow"))?;
        total_scheduled_accumulated = total_scheduled_accumulated
            .checked_add(accumulated)
            .ok_or_else(|| corrupt("total scheduled accumulated overflow"))?;

        schedules.push(AssetScheduleReconciliationRow {
            schedule: schedule.clone(),
            cost_account: source.account_ref,
            accumulated_account: schedule.spec.accumulated_account,
            original_cost: source.amount,
            active_cost: Amount::new(unit, active_cost),
            active_salvage: Amount::new(unit, if live { state.active_salvage } else { 0 }),
            accumulated: Amount::new(unit, accumulated),
            carrying_amount: Amount::new(unit, carrying),
            net_impairment: Amount::new(unit, if live { state.net_impairment } else { 0 }),
            impairment_framework: state.impairment_framework,
            retired_by: state.retired_by,
        });
    }
    schedules.sort_by(|a, b| a.schedule.spec.name.cmp(&b.schedule.spec.name));

    let mut account_ties = Vec::new();
    let mut differences = Vec::new();
    let mut total_ledger_scheduled_cost = 0i128;
    let mut total_ledger_scheduled_accumulated = 0i128;

    for &acc_vid in &governed_cost_accounts {
        let acc = accounts_by_vid
            .get(&acc_vid)
            .ok_or_else(|| corrupt("governed cost account missing from chart"))?;
        let reg_val = *reg_cost_by_acc.get(&acc_vid).unwrap_or(&0);
        let led_val = *ledger_net_debit.get(&acc_vid).unwrap_or(&0);
        let diff = led_val
            .checked_sub(reg_val)
            .ok_or_else(|| corrupt("cost difference overflow"))?;
        total_ledger_scheduled_cost = total_ledger_scheduled_cost
            .checked_add(led_val)
            .ok_or_else(|| corrupt("ledger cost total overflow"))?;
        account_ties.push(AssetAccountTieRow {
            account_vid: acc_vid,
            account_code: acc.code.clone(),
            account_name: acc.name.clone(),
            is_accumulated_contra: false,
            register_balance: Amount::new(unit, reg_val),
            ledger_balance: Amount::new(unit, led_val),
            difference: Amount::new(unit, diff),
        });
        if diff != 0 {
            differences.push(AssetRegisterDifference {
                account_vid: acc_vid,
                account_code: acc.code.clone(),
                is_accumulated_contra: false,
                register_balance: Amount::new(unit, reg_val),
                ledger_balance: Amount::new(unit, led_val),
                difference: Amount::new(unit, diff),
                detail: format!(
                    "asset cost account `{}` ledger balance ({led_val}) differs from asset register ({reg_val}) by {diff}",
                    acc.code
                ),
                unnamed_credits: Vec::new(),
            });
        }
    }

    let named = named_legs(history.schedules.values());
    for &acc_vid in &governed_accum_accounts {
        let acc = accounts_by_vid
            .get(&acc_vid)
            .ok_or_else(|| corrupt("governed accumulated account missing from chart"))?;
        let reg_val = *reg_accum_by_acc.get(&acc_vid).unwrap_or(&0);
        // Contra-asset accumulated depreciation is credit-normal, so ledger credit-net = -net_debit.
        let led_val = ledger_net_debit
            .get(&acc_vid)
            .copied()
            .unwrap_or(0)
            .checked_neg()
            .ok_or_else(|| corrupt("accumulated ledger negation overflow"))?;
        let diff = led_val
            .checked_sub(reg_val)
            .ok_or_else(|| corrupt("accumulated difference overflow"))?;
        total_ledger_scheduled_accumulated = total_ledger_scheduled_accumulated
            .checked_add(led_val)
            .ok_or_else(|| corrupt("ledger accumulated total overflow"))?;
        account_ties.push(AssetAccountTieRow {
            account_vid: acc_vid,
            account_code: acc.code.clone(),
            account_name: acc.name.clone(),
            is_accumulated_contra: true,
            register_balance: Amount::new(unit, reg_val),
            ledger_balance: Amount::new(unit, led_val),
            difference: Amount::new(unit, diff),
        });
        if diff != 0 {
            let mut detail = format!(
                "accumulated depreciation account `{}` ledger balance ({led_val}) differs from asset register ({reg_val}) by {diff}",
                acc.code
            );
            let mut unnamed = BTreeSet::new();
            for row in schedules
                .iter()
                .filter(|row| row.accumulated_account == acc_vid)
            {
                let source = row.schedule.spec.acquisition.vid;
                if live_source(&history, source).map_err(|r| corrupt(r.message))? {
                    let entry = &history.entries[&source].0;
                    unnamed.extend(
                        unnamed_credits(&entry.proposal, source, acc_vid, &named)
                            .into_iter()
                            .map(|ordinal| (source, ordinal)),
                    );
                }
            }
            for (source, ordinal) in &unnamed {
                detail.push_str(&format!(
                    "; leg {ordinal} of entry {:032x} credits it, and no schedule names that leg",
                    source.0
                ));
            }
            differences.push(AssetRegisterDifference {
                account_vid: acc_vid,
                account_code: acc.code.clone(),
                is_accumulated_contra: true,
                register_balance: Amount::new(unit, reg_val),
                ledger_balance: Amount::new(unit, led_val),
                difference: Amount::new(unit, diff),
                detail,
                unnamed_credits: unnamed.into_iter().collect(),
            });
        }
    }
    account_ties.sort_by(|a, b| a.account_code.cmp(&b.account_code));
    differences.sort_by(|a, b| a.account_code.cmp(&b.account_code));

    // List debit-normal Asset accounts with a balance and no schedule, such as
    // Land, as "not scheduled". An account whose role says it holds something
    // else, such as cash or inventory, is not a fixed asset. One without any
    // role stays on the list, because nothing says what it holds.
    let roles = crate::account_role::AccountRoles::fold(
        history
            .entries
            .iter()
            .map(|(&vid, (entry, recorded_at))| (vid, entry, *recorded_at)),
    )?;
    let other_assets: BTreeSet<VId> = roles
        .assigned()
        .map(|control| control.spec.account)
        .filter(|&account| !roles.holds(account, "fixed_asset"))
        .collect();
    let mut unscheduled_assets = Vec::new();
    let mut total_unscheduled_cost = 0i128;
    for (&acc_vid, acc) in &accounts_by_vid {
        if acc.account_type != AccountType::ASSET.0 || acc.normal_balance != 0 {
            continue;
        }
        if governed_cost_accounts.contains(&acc_vid)
            || governed_accum_accounts.contains(&acc_vid)
            || other_assets.contains(&acc_vid)
        {
            continue;
        }
        let led_val = *ledger_net_debit.get(&acc_vid).unwrap_or(&0);
        if led_val == 0 {
            continue;
        }
        total_unscheduled_cost = total_unscheduled_cost
            .checked_add(led_val)
            .ok_or_else(|| corrupt("unscheduled asset total overflow"))?;
        unscheduled_assets.push(UnscheduledAssetAccount {
            account_vid: acc_vid,
            account_code: acc.code.clone(),
            account_name: acc.name.clone(),
            status: "not scheduled",
            ledger_balance: Amount::new(unit, led_val),
        });
    }
    unscheduled_assets.sort_by(|a, b| a.account_code.cmp(&b.account_code));

    Ok(Ok(AssetRegisterReconciliation {
        known_at: at,
        unit,
        schedules,
        account_ties,
        unscheduled_assets,
        differences,
        total_scheduled_cost: Amount::new(unit, total_scheduled_cost),
        total_scheduled_accumulated: Amount::new(unit, total_scheduled_accumulated),
        total_unscheduled_cost: Amount::new(unit, total_unscheduled_cost),
        total_ledger_scheduled_cost: Amount::new(unit, total_ledger_scheduled_cost),
        total_ledger_scheduled_accumulated: Amount::new(unit, total_ledger_scheduled_accumulated),
    }))
}

/// Fresh native admission, after ordinary exact outcome recognition. Source
/// corrections point-witness even an absent schedule projection, closing the
/// race in which a schedule is registered after a reversal was prepared.
pub(crate) fn validate_post<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    proposal: &EntryPayload,
    capability: &Capability,
) -> Outcome<()> {
    for leg in &proposal.legs {
        for application in &leg.settles {
            if let Some(row) = txn.vertex(db, application.target.vid)?
                && row.labels.contains(&label::ENTRY)
            {
                let target = crate::entry_storage::decode_staged(txn, db, &row)?;
                if has_basis(&target.proposal) {
                    return Ok(Err(invalid(
                        "scheduled asset charges cannot be application targets; use their exact reversal lifecycle",
                    )));
                }
            }
            if txn
                .vertex(db, source_guard_vid(book.book_id, application.target.vid))?
                .is_some()
            {
                if let Err(r) = authorize(db, book, capability)? {
                    return Ok(Err(r));
                }
                let history = history(db, cx, book, txn.basis())?;
                if history.schedules.values().any(|schedule| {
                    schedule
                        .governed_legs()
                        .contains(&(application.target.vid, application.ordinal))
                }) {
                    return Ok(Err(invalid(
                        "applications against a scheduled acquisition require an asset disposal lifecycle; this profile supports exact source reversal only",
                    )));
                }
            }
        }
    }
    if let Some(basis) = proposal.asset_charge_basis().map_err(corrupt)? {
        if proposal.class == EntryClass::REVERSAL {
            // Normal reversal admission independently enforces the exact
            // side-swap and identical asset marker, including nested reversals.
            let history = history(db, cx, book, txn.basis())?;
            let Some(schedule) = history.schedules.get(&basis.schedule.vid) else {
                return Ok(Err(invalid("charge reversal has no schedule")));
            };
            if schedule.entry != basis.schedule
                || proposal.supersession.len() != 1
                || proposal.supersession[0].kind != SupersessionKind::Reverses
            {
                return Ok(Err(invalid(
                    "charge reversal must retain its schedule and exact target",
                )));
            }
            let target = proposal.supersession[0].target;
            let Some((original, original_recorded)) = history.entries.get(&target.vid) else {
                return Ok(Err(invalid("charge reversal target is absent")));
            };
            let original_recorded = *original_recorded;
            if original.entry_digest != target.entry_digest
                || !crate::post::exact_side_swap(&original.proposal, proposal)
            {
                return Ok(Err(invalid(
                    "asset charge reversals must be exact recorded side swaps",
                )));
            }
            let cost = match source_leg(&history, schedule) {
                Ok(v) => v.amount,
                Err(r) => return Ok(Err(r)),
            };
            let leg = proposal
                .legs
                .get(1)
                .ok_or_else(|| corrupt("charge reversal lacks contra leg"))?;
            let delta = if leg.side == Side::Credit {
                leg.amount.mantissa
            } else {
                leg.amount
                    .mantissa
                    .checked_neg()
                    .ok_or_else(|| corrupt("charge reversal negation overflow"))?
            };
            let state = &history.states[&schedule.entry.vid];
            if let Some(retired) = state.retired_by {
                return Ok(Err(asset_lifecycle(
                    format!(
                        "charge reversal refused: schedule `{}` was retired by disposal {:032x}; reverse the disposal first",
                        schedule.spec.name, retired.vid.0
                    ),
                    format!(
                        "reverse disposal {:032x} with `fa reverse {:032x} --reason DataEntryError` before reversing earlier depreciation",
                        retired.vid.0, retired.vid.0
                    ),
                )));
            }
            if let Some(later_event) =
                state.standing_lifecycle_after(&history.entries, original_recorded)
            {
                return Ok(Err(asset_lifecycle(
                    format!(
                        "charge reversal refused: schedule `{}` has a later standing disposal or impairment ({:032x}); reverse later asset lifecycle events first",
                        schedule.spec.name, later_event.0
                    ),
                    format!(
                        "reverse later lifecycle entry {:032x} with `fa reverse {:032x} --reason DataEntryError` before reversing this charge",
                        later_event.0, later_event.0
                    ),
                )));
            }
            let recognized = state
                .recognized
                .checked_add(delta)
                .ok_or_else(|| corrupt("charge reversal amount overflow"))?;
            let max_dep = state
                .active_cost
                .checked_sub(state.active_salvage)
                .ok_or_else(|| corrupt("active cost less salvage underflow"))?;
            if recognized < 0 || recognized > max_dep {
                return Ok(Err(invalid(
                    "reinstating a reversed charge would escape cost less salvage; reverse subsequent recognition first",
                )));
            }
            let ceiling = recognized_ceiling(db, book, schedule, state, cost.unit, txn.basis())?;
            if recognized > ceiling {
                return Ok(Err(invalid(
                    "reinstating this charge would duplicate cost already caught up through the covered period; reverse the later recognition first",
                )));
            }
            if delta > 0
                && !match live_source(&history, schedule.spec.acquisition.vid) {
                    Ok(value) => value,
                    Err(r) => return Ok(Err(r)),
                }
            {
                return Ok(Err(invalid(
                    "a charge cannot be reinstated against a reversed acquisition",
                )));
            }
        } else {
            if basis.known_at > txn.basis() {
                return Ok(Err(invalid("the charge observation is in the future")));
            }
            let expected = match derive(db, cx, book, basis.clone())? {
                Ok(p) => p,
                Err(r) => return Ok(Err(r)),
            };
            if basis.known_at != txn.basis() {
                let current = match derive(
                    db,
                    cx,
                    book,
                    AssetChargeBasis {
                        known_at: txn.basis(),
                        ..basis
                    },
                )? {
                    Ok(p) => p,
                    Err(r) => return Ok(Err(changed(r.message))),
                };
                if current.schedule != expected.schedule
                    || current.cost != expected.cost
                    || current.target != expected.target
                    || current.recognized != expected.recognized
                    || current.delta != expected.delta
                    || current.effective_date != expected.effective_date
                    || current.legs != expected.legs
                    || current.high_water != expected.high_water
                {
                    return Ok(Err(changed(
                        "the independently recomputed financial state differs",
                    )));
                }
            }
            if expected.is_noop()
                || proposal.class != EntryClass::ADJUSTING
                || proposal.legs != expected.legs
                || proposal.effective_date != expected.effective_date
                || proposal.effective_period.as_ref() != Some(&expected.basis.through_period)
                || proposal.base_totals.is_some()
                || proposal.pending.is_some()
                || proposal.control.is_some()
                || proposal.extensions.len() != 1
                || !proposal.supersession.is_empty()
                || !matches!(proposal.origin, EntryOrigin::Intent { intent_kind: 1, .. })
            {
                return Ok(Err(invalid(
                    "the proposed charge differs from its journal-derived cumulative schedule",
                )));
            }
        }
    }
    if let Some(disp) = proposal.asset_disposal().map_err(corrupt)? {
        if proposal.class == EntryClass::REVERSAL {
            let history = history(db, cx, book, txn.basis())?;
            let Some(schedule) = history.schedules.get(&disp.schedule.vid) else {
                return Ok(Err(invalid("disposal reversal has no schedule")));
            };
            if schedule.entry != disp.schedule
                || proposal.supersession.len() != 1
                || proposal.supersession[0].kind != SupersessionKind::Reverses
            {
                return Ok(Err(invalid(
                    "disposal reversal must retain its schedule and exact target",
                )));
            }
            let target = proposal.supersession[0].target;
            let Some((original, _)) = history.entries.get(&target.vid) else {
                return Ok(Err(invalid("disposal reversal target is absent")));
            };
            if original.entry_digest != target.entry_digest
                || !crate::post::exact_side_swap(&original.proposal, proposal)
            {
                return Ok(Err(invalid(
                    "asset disposal reversals must be exact recorded side swaps",
                )));
            }
            let state = &history.states[&schedule.entry.vid];
            if state.active_events.last() != Some(&target.vid) {
                return Ok(Err(asset_lifecycle(
                    "reverse subsequent asset lifecycle entries on this schedule before reversing this disposal",
                    format!(
                        "reverse the latest lifecycle entry on `{}` first with `fa reverse <vid> --reason DataEntryError`",
                        schedule.spec.name
                    ),
                )));
            }
        } else {
            if disp.known_at > txn.basis() {
                return Ok(Err(invalid("the disposal observation is in the future")));
            }
            let expected = match derive_disposal(db, cx, book, disp.clone())? {
                Ok(p) => p,
                Err(r) => return Ok(Err(r)),
            };
            if disp.known_at != txn.basis() {
                let current = match derive_disposal(
                    db,
                    cx,
                    book,
                    AssetDisposalSpec {
                        known_at: txn.basis(),
                        ..disp
                    },
                )? {
                    Ok(p) => p,
                    Err(r) => return Ok(Err(changed(r.message))),
                };
                if current.legs != expected.legs
                    || current.amounts != expected.amounts
                    || current.split != expected.split
                {
                    return Ok(Err(changed(
                        "the independently recomputed asset disposal state differs",
                    )));
                }
            }
            if proposal.class != EntryClass::ADJUSTING
                || proposal.legs != expected.legs
                || proposal.effective_date != expected.spec.disposal_date
                || proposal.base_totals.is_some()
                || proposal.pending.is_some()
                || proposal.control.is_some()
                || proposal.extensions.len() != 1
                || !proposal.supersession.is_empty()
                || !matches!(proposal.origin, EntryOrigin::Intent { intent_kind: 1, .. })
            {
                return Ok(Err(invalid(
                    "the proposed asset disposal differs from its journal-derived derecognition law",
                )));
            }
        }
    }
    if let Some(imp) = proposal.asset_impairment().map_err(corrupt)? {
        if proposal.class == EntryClass::REVERSAL {
            let history = history(db, cx, book, txn.basis())?;
            let Some(schedule) = history.schedules.get(&imp.schedule.vid) else {
                return Ok(Err(invalid("impairment reversal has no schedule")));
            };
            if schedule.entry != imp.schedule
                || proposal.supersession.len() != 1
                || proposal.supersession[0].kind != SupersessionKind::Reverses
            {
                return Ok(Err(invalid(
                    "impairment reversal must retain its schedule and exact target",
                )));
            }
            let target = proposal.supersession[0].target;
            let Some((original, _)) = history.entries.get(&target.vid) else {
                return Ok(Err(invalid("impairment reversal target is absent")));
            };
            if original.entry_digest != target.entry_digest
                || !crate::post::exact_side_swap(&original.proposal, proposal)
            {
                return Ok(Err(invalid(
                    "asset impairment reversals must be exact recorded side swaps",
                )));
            }
            let state = &history.states[&schedule.entry.vid];
            if state.active_events.last() != Some(&target.vid) {
                return Ok(Err(asset_lifecycle(
                    "reverse subsequent asset lifecycle entries on this schedule before reversing this impairment",
                    format!(
                        "reverse the latest lifecycle entry on `{}` first with `fa reverse <vid> --reason DataEntryError`",
                        schedule.spec.name
                    ),
                )));
            }
        } else {
            if imp.known_at > txn.basis() {
                return Ok(Err(invalid("the impairment observation is in the future")));
            }
            if !proposal
                .evidence
                .iter()
                .any(|ev| ev.document_oid == imp.memo_document)
            {
                return Ok(Err(invalid(
                    "impairment entries must cite their memo_document in proposal.evidence",
                )));
            }
            let expected = match derive_impairment(db, cx, book, imp.clone())? {
                Ok(p) => p,
                Err(r) => return Ok(Err(r)),
            };
            if imp.known_at != txn.basis() {
                let current = match derive_impairment(
                    db,
                    cx,
                    book,
                    AssetImpairmentSpec {
                        known_at: txn.basis(),
                        ..imp
                    },
                )? {
                    Ok(p) => p,
                    Err(r) => return Ok(Err(changed(r.message))),
                };
                if current.legs != expected.legs || current.amount != expected.amount {
                    return Ok(Err(changed(
                        "the independently recomputed asset impairment state differs",
                    )));
                }
            }
            if proposal.class != EntryClass::ADJUSTING
                || proposal.legs != expected.legs
                || proposal.effective_date != expected.spec.impairment_date
                || proposal.base_totals.is_some()
                || proposal.pending.is_some()
                || proposal.control.is_some()
                || proposal.extensions.len() != 1
                || !proposal.supersession.is_empty()
                || !matches!(proposal.origin, EntryOrigin::Intent { intent_kind: 1, .. })
            {
                return Ok(Err(invalid(
                    "the proposed asset impairment differs from its journal-derived law",
                )));
            }
        }
    }
    for link in &proposal.supersession {
        if let Some(row) = txn.vertex(db, link.target.vid)?
            && row.labels.contains(&label::ENTRY)
        {
            let target = crate::entry_storage::decode_staged(txn, db, &row)?;
            if has_basis(&target.proposal) && proposal.class != EntryClass::REVERSAL {
                return Ok(Err(invalid(
                    "scheduled asset charges support exact reversal only; estimates and replacement corrections require a separate lifecycle protocol",
                )));
            }
        }
        let mut source = link.target.vid;
        let mut seen = BTreeSet::new();
        loop {
            if !seen.insert(source) {
                return Err(corrupt("cyclic acquisition correction ancestry"));
            }
            // Witness absence at every ancestor as well as a present guard:
            // registration on an ungoverned root must conflict with this plan.
            if txn
                .vertex(db, source_guard_vid(book.book_id, source))?
                .is_some()
            {
                break;
            }
            let Some(row) = txn.vertex(db, source)? else {
                break;
            };
            if !row.labels.contains(&label::ENTRY) {
                break;
            }
            let target = crate::entry_storage::decode_staged(txn, db, &row)?;
            if target.proposal.class != EntryClass::REVERSAL
                || target.proposal.supersession.len() != 1
                || target.proposal.supersession[0].kind != SupersessionKind::Reverses
            {
                break;
            }
            source = target.proposal.supersession[0].target.vid;
        }
        if txn
            .vertex(db, source_guard_vid(book.book_id, source))?
            .is_none()
        {
            continue;
        }
        if let Err(r) = authorize(db, book, capability)? {
            return Ok(Err(r));
        }
        let history = history(db, cx, book, txn.basis())?;
        let governed = history
            .schedules
            .values()
            .filter(|schedule| schedule.spec.acquisition.vid == source)
            .collect::<Vec<_>>();
        if governed.is_empty() {
            return Err(corrupt("source guard has no schedule"));
        }
        if proposal.class != EntryClass::REVERSAL || link.kind != SupersessionKind::Reverses {
            return Ok(Err(invalid(
                "a scheduled acquisition supports exact reversal only; replacement, reclassification and estimate revision need an asset lifecycle protocol",
            )));
        }
        if governed
            .iter()
            .any(|schedule| history.states[&schedule.entry.vid].has_standing_activity())
        {
            return Ok(Err(asset_lifecycle(
                "reverse the acquisition's recognized asset charges, disposals, and impairments before reversing its source",
                "inspect standing schedule activity with `fa verify assets --json` and reverse all recognized charges, disposals, and impairments with `fa reverse <vid> --reason DataEntryError` first",
            )));
        }
    }
    Ok(Ok(()))
}

/// Add only a rebuildable conflict witness to the ordinary posting batch.
pub(crate) fn stage_post<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    entry: &Entry,
    vid: VId,
    batch: &mut WriteBatch,
    tracker: &mut crate::batch::TemplateByteTracker,
) -> Result<(), KernelError> {
    let schedule_vid = if let Some(basis) = entry.proposal.asset_charge_basis().map_err(corrupt)? {
        basis.schedule.vid
    } else if let Some(disp) = entry.proposal.asset_disposal().map_err(corrupt)? {
        disp.schedule.vid
    } else if let Some(imp) = entry.proposal.asset_impairment().map_err(corrupt)? {
        imp.schedule.vid
    } else {
        return Ok(());
    };
    let row = txn
        .vertex(db, schedule_vid)?
        .ok_or_else(|| corrupt("asset schedule disappeared"))?;
    let schedule = declared(&row, book.book_id)?
        .ok_or_else(|| corrupt("asset entry does not name a schedule control"))?;
    let guard = source_guard_vid(book.book_id, schedule.spec.acquisition.vid);
    let old = txn.vertex_scalar(db, guard, property::FA_PAYLOAD)?;
    let next = scalar_bytes(
        "asset source guard",
        guard_bytes(
            book.book_id,
            schedule.spec.acquisition,
            EntryRef {
                vid,
                entry_digest: entry.entry_digest,
            },
        )?,
    )?;
    tracker.set_vertex_property(
        relation::HAS_LEG,
        guard,
        property::FA_PAYLOAD,
        old,
        Some(next),
    );
    stage_guard(
        txn,
        db,
        batch,
        book.book_id,
        schedule.spec.acquisition,
        EntryRef {
            vid,
            entry_digest: entry.entry_digest,
        },
    )
}

/// Rebuild all immutable schedules, cumulative charges and source witnesses.
pub fn verify_asset_schedules<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
) -> Result<crate::schedule::ScheduleVerification, KernelError> {
    // Legacy books with no asset-cost objects need no additional historical
    // window merely to retain their existing schedule verification contract.
    let mut present = false;
    for row in crate::op_witness::vertices(db)? {
        if row.labels.contains(&label::ASSET_SCHEDULE) {
            present = true;
            break;
        }
        if row.labels.contains(&label::ENTRY) {
            let entry = crate::entry_storage::decode_at(db, &row, db.frontier()?)?;
            if has_lifecycle_extension(&entry.proposal)
                || matches!(
                    entry.proposal.control,
                    Some(ControlPayload::SchemaChange {
                        kind: SCHEMA_CHANGE_ASSET_SCHEDULE,
                        ..
                    })
                )
            {
                present = true;
                break;
            }
        }
    }
    if !present {
        return Ok(crate::schedule::ScheduleVerification::default());
    }
    let history = history(db, cx, book, db.frontier()?)?;
    Ok(crate::schedule::ScheduleVerification {
        schedules_checked: history.schedules.len(),
        executed: history
            .entries
            .values()
            .filter(|(entry, _)| {
                entry.proposal.class == EntryClass::ADJUSTING && has_basis(&entry.proposal)
            })
            .count(),
        cancelled: 0,
        drift: Vec::new(),
    })
}
