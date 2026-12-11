//! Cash-flow solvency with authenticated obligation and commitment maturity
//! schedules (plan §11.6, `FA-EVID-L53`, bead `fa-5dpd`).
//!
//! Version 2 of `solvency.cash_flow_test` folded posted liability entries by
//! their booking `effective_date`, treating every liability booked on or before
//! `as_of + horizon_days` as maturing inside the horizon and computing
//! `horizon_end` with `horizon_days as i32` + `saturating_add`.
//!
//! This module provides:
//! 1. Checked civil-day horizon arithmetic (`checked_horizon_end`) with no
//!    narrowing cast or saturation (`horizon_days == 0`, `u32::MAX`, and civil
//!    date extrema overflowing `i32::MAX` are refused with typed parameter
//!    errors).
//! 2. A versioned, canonically encoded `AuthenticatedObligationSchedule`
//!    (`fa:solvency-obligation-schedule:v1`) and per-entry inline maturity
//!    extension (`fa:obligation-maturity:v1|v2`) carrying contractual installment
//!    maturity dates, exact outstanding amounts, settlement targets, off-ledger
//!    commitments, expected inflows, and document `EvidenceRef`s.
//! 3. Schedule completeness verification against the snapshot's open liability
//!    legs at `as_of`: every open liability leg in scope must be accounted for
//!    exactly once, live settlements (`leg.settles`) are applied once in
//!    deterministic order without double-counting, `PENDING` entries do not
//!    relieve obligations, and obligations maturing strictly after
//!    `horizon_end` remain in `deferred_obligations` rather than
//!    `maturing_obligations`.

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::genesis::{BookContext, UnitPolicy};
use fa_model::{AccountType, EncodeError, EntryClass, EvidenceRef, Id128, Oid, Writer};
use fa_money::{Amount, Side, UnitId};
use fa_time::DateDay;
use fgdb_crypto::Hasher;
use fgdb_types::{CommitSeq, VId};

use crate::amount::{
    amount_difference, amount_magnitude, amount_negated, amount_scaled_bps, amount_sum, signed_leg,
};
use crate::jet::finding;
use crate::{
    Cite, Finding, LanternError, MAX_CITES, Meter, Severity, Snapshot, SnapshotEntry, Statistic,
};

/// Domain tag for canonical `AuthenticatedObligationSchedule` bytes.
pub const OBLIGATION_SCHEDULE_DOMAIN: &[u8] = b"fa:solvency-obligation-schedule:v1";

/// Domain tag for per-unit cash-flow solvency certificate closure digests.
pub const SOLVENCY_CLOSURE_DOMAIN: &[u8] = b"fa:solvency-cash-flow-closure:v1";

/// Domain tag for canonical min-plus cash-flow liquidity envelope wire bytes (`fa-r8zg.3`).
pub const LIQUIDITY_ENVELOPE_FORMAT: &[u8] = b"fa:cash-flow-liquidity-envelope:v1";

/// Entry extension 33, `fa:obligation-maturity:v1|v2`: the per-entry inline
/// obligation maturity terms, registered and validated by fa-model.
pub const OBLIGATION_MATURITY_EXT_TAG: u16 = fa_model::entry::OBLIGATION_MATURITY_EXTENSION;

/// Domain tag for canonical `AuthenticatedValuationSchedule` bytes (`fa-8j3g`).
pub const VALUATION_SCHEDULE_DOMAIN: &[u8] = b"fa:solvency-valuation-schedule:v1";

/// Domain tag for per-unit balance-sheet solvency certificate closure digests (`fa-8j3g`).
pub const BALANCE_SHEET_CLOSURE_DOMAIN: &[u8] = b"fa:solvency-balance-sheet-closure:v1";

/// Entry extension 34, `fa:valuation-adjustment:v1`: per-entry inline
/// valuation adjustments, registered and validated by fa-model (`fa-8j3g`).
pub const VALUATION_ADJUSTMENT_EXT_TAG: u16 = fa_model::entry::VALUATION_ADJUSTMENT_EXTENSION;

/// Current schema version of `AuthenticatedObligationSchedule` and `AuthenticatedValuationSchedule`.
pub const SCHEDULE_SCHEMA_VERSION: u16 = 1;

/// The day a solvency procedure judges: the coordinate's effective date, or
/// else the latest effective date among the live postings.
fn as_of_day(snapshot: &Snapshot) -> Result<DateDay, LanternError> {
    if let Some(day) = snapshot.coordinate.effective_through {
        return Ok(day);
    }
    Ok(snapshot
        .live_postings()?
        .iter()
        .map(|e| e.entry.proposal.effective_date)
        .max()
        .unwrap_or(DateDay(0)))
}

/// Select the accounting position once. When no date was requested the
/// last surviving posting dates the maturity horizon, but a later reversal
/// still governs whether a posting belongs to this position.
pub(crate) struct CashFlowPosition<'a> {
    pub(crate) as_of: DateDay,
    entries: Vec<&'a SnapshotEntry>,
}

impl<'a> CashFlowPosition<'a> {
    pub(crate) fn select(snapshot: &'a Snapshot, version: u16) -> Result<Self, LanternError> {
        let through = snapshot.coordinate.effective_through;
        let mut entries = snapshot.live_postings_through(through)?;
        let as_of = through.unwrap_or_else(|| {
            entries
                .iter()
                .map(|e| e.entry.proposal.effective_date)
                .max()
                .unwrap_or(DateDay(0))
        });
        if version == 5 && through.is_none() {
            // Replay v5's inferred cutoff exactly.
            entries = snapshot.live_postings_through(Some(as_of))?;
        }
        Ok(Self { as_of, entries })
    }
}

/// Compute `as_of + horizon_days` using checked civil-day arithmetic with no
/// narrowing cast or saturation (`fa-5dpd`).
pub fn checked_horizon_end(
    procedure: &str,
    as_of: DateDay,
    horizon_days: u32,
) -> Result<DateDay, LanternError> {
    if horizon_days == 0 {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "horizon_days".into(),
            message: "must be >= 1".into(),
        });
    }
    let delta = i32::try_from(horizon_days).map_err(|_| LanternError::Parameter {
        procedure: procedure.into(),
        name: "horizon_days".into(),
        message: format!("horizon_days {horizon_days} exceeds civil-day i32::MAX bound"),
    })?;
    let end_days = as_of
        .0
        .checked_add(delta)
        .ok_or_else(|| LanternError::Parameter {
            procedure: procedure.into(),
            name: "horizon_days".into(),
            message: format!(
                "as_of day {} + horizon_days {horizon_days} overflows civil-day range",
                as_of.0
            ),
        })?;
    Ok(DateDay(end_days))
}

/// The inline terms' types and codec live in fa-model, where the kernel
/// validates them against the legs before an entry carrying them posts.
pub use fa_model::obligation::{InlineObligationTerms, ObligationInstallment, ObligationStatus};

/// One authenticated obligation row in an [`AuthenticatedObligationSchedule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledObligation {
    pub entry: VId,
    pub ordinal: u16,
    pub account: VId,
    pub unit: UnitId,
    pub entity: Option<VId>,
    pub status: ObligationStatus,
    /// Contractual installments before or after `as_of`. Live settlements are
    /// applied once in chronological installment order (`due_date` ascending)
    /// when `installments` represent the original schedule, or `installments`
    /// may already equal the exact remaining open amount at `as_of`.
    pub installments: Vec<ObligationInstallment>,
    pub evidence_refs: Vec<EvidenceRef>,
}

/// A declared commitment (off-ledger or linked to an existing liability leg).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredCommitment {
    pub commitment_id: String,
    pub due_date: DateDay,
    pub amount: Amount,
    pub entity: Option<VId>,
    /// When `Some((entry, ordinal))`, this commitment must match the unit,
    /// entity, and exact remaining contractual amount due on `due_date` for
    /// that booked liability leg. The matching installment is counted once;
    /// commitments for distinct due dates of the same leg are allowed.
    pub settles_entry: Option<(VId, u16)>,
    pub evidence_refs: Vec<EvidenceRef>,
}

/// A declared expected cash inflow within the horizon, tracked separately from
/// `liquid_cash` at `as_of`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedInflow {
    pub inflow_id: String,
    pub due_date: DateDay,
    pub amount: Amount,
    pub entity: Option<VId>,
    pub evidence_refs: Vec<EvidenceRef>,
}

/// Versioned, authenticated obligation and commitment schedule bound to a
/// snapshot coordinate (`book_id`, `known_at`, `as_of`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedObligationSchedule {
    pub schema_version: u16,
    pub book_id: Id128,
    pub known_at: CommitSeq,
    pub as_of: DateDay,
    pub unit_filter: Option<UnitId>,
    pub entity_filter: Option<VId>,
    pub obligations: Vec<ScheduledObligation>,
    pub commitments: Vec<DeclaredCommitment>,
    pub expected_inflows: Vec<ExpectedInflow>,
}

impl AuthenticatedObligationSchedule {
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.u16(self.schema_version)
            .fixed(&self.book_id.0)
            .u64(self.known_at.0)
            .i32(self.as_of.0)
            .opt(self.unit_filter.as_ref(), |w, u| {
                w.u32(u.0);
            })
            .opt(self.entity_filter.as_ref(), |w, e| {
                w.u128(e.0);
            })
            .list(&self.obligations, |w, ob| {
                w.u128(ob.entry.0)
                    .u16(ob.ordinal)
                    .u128(ob.account.0)
                    .u32(ob.unit.0)
                    .opt(ob.entity.as_ref(), |w, e| {
                        w.u128(e.0);
                    })
                    .u8(ob.status.tag());
                if let ObligationStatus::Disputed { reason_code } = ob.status {
                    w.u16(reason_code);
                }
                w.list(&ob.installments, |w, inst| {
                    w.i32(inst.due_date.0).i128(inst.amount);
                })
                .list(&ob.evidence_refs, |w, ev| {
                    w.fixed(&ev.document_oid.0)
                        .fixed(&ev.doc_commit)
                        .u8(ev.role);
                });
            })
            .list(&self.commitments, |w, c| {
                w.str(&c.commitment_id)
                    .i32(c.due_date.0)
                    .u32(c.amount.unit.0)
                    .i128(c.amount.mantissa)
                    .opt(c.entity.as_ref(), |w, e| {
                        w.u128(e.0);
                    })
                    .opt(c.settles_entry.as_ref(), |w, (entry, ord)| {
                        w.u128(entry.0).u16(*ord);
                    })
                    .list(&c.evidence_refs, |w, ev| {
                        w.fixed(&ev.document_oid.0)
                            .fixed(&ev.doc_commit)
                            .u8(ev.role);
                    });
            })
            .list(&self.expected_inflows, |w, inf| {
                w.str(&inf.inflow_id)
                    .i32(inf.due_date.0)
                    .u32(inf.amount.unit.0)
                    .i128(inf.amount.mantissa)
                    .opt(inf.entity.as_ref(), |w, e| {
                        w.u128(e.0);
                    })
                    .list(&inf.evidence_refs, |w, ev| {
                        w.fixed(&ev.document_oid.0)
                            .fixed(&ev.doc_commit)
                            .u8(ev.role);
                    });
            });
        w.finish()
    }

    pub fn schedule_digest(&self) -> Result<[u8; 32], EncodeError> {
        let bytes = self.encode()?;
        let mut h = Hasher::new();
        h.update(OBLIGATION_SCHEDULE_DOMAIN);
        h.update(&bytes);
        Ok(h.finalize().0)
    }
}

/// Registered same-day cash-flow ordering law (`fa-r8zg.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SameDayOrder {
    /// Outflows clear before same-day inflows arrive (`C(t-1) - O(t) + L(t) - F(t)` checked first).
    ConservativeOutflowsFirst,
    /// Inflows and outflows net at end of day (`C(t-1) + I(t) - O(t) + L(t) - F(t)`).
    EndOfDayNet,
}

impl SameDayOrder {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ConservativeOutflowsFirst => 1,
            Self::EndOfDayNet => 2,
        }
    }
}

/// One scheduled contractual cash outflow entering the min-plus liquidity envelope.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ScheduledCashOutflow {
    pub obligation_oid: Oid,
    pub due_date: DateDay,
    pub amount_mantissa: i128,
}

/// One scheduled expected cash inflow entering the min-plus liquidity envelope.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ScheduledCashInflow {
    pub inflow_oid: Oid,
    pub due_date: DateDay,
    pub amount_mantissa: i128,
}

/// Documented committed credit-line ceiling `L(t)` active on `[available_from, expires_on]`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CreditLineFacility {
    pub facility_oid: Oid,
    pub ceiling_mantissa: i128,
    pub available_from: DateDay,
    pub expires_on: DateDay,
}

/// Contractual minimum-cash covenant floor `F(t)` active on `[effective_from, effective_through]`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CovenantFloor {
    pub covenant_oid: Oid,
    pub min_cash_mantissa: i128,
    pub effective_from: DateDay,
    pub effective_through: DateDay,
}

/// One discrete checkpoint day on the min-plus liquidity trajectory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiquidityEnvelopePoint {
    pub day: DateDay,
    pub opening_cash: i128,
    pub outflows: i128,
    pub inflows: i128,
    pub closing_cash: i128,
    pub credit_ceiling: i128,
    pub covenant_floor: i128,
    pub min_headroom: i128,
}

/// Exact discrete running-minimum (min-plus / tropical) liquidity envelope over
/// `[as_of, horizon_end]` (`fa-r8zg.3`), computed in checked `i128` mantissas
/// with zero floats and replayable offline by pure-`std` `fa-verify`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiquidityEnvelope {
    pub as_of: DateDay,
    pub horizon_end: DateDay,
    pub ordering: SameDayOrder,
    pub initial_cash: i128,
    pub outflows: Vec<ScheduledCashOutflow>,
    pub inflows: Vec<ScheduledCashInflow>,
    pub credit_lines: Vec<CreditLineFacility>,
    pub covenants: Vec<CovenantFloor>,
    pub points: Vec<LiquidityEnvelopePoint>,
    pub first_breach_date: Option<DateDay>,
    pub min_headroom_mantissa: i128,
    pub peak_deficit_mantissa: i128,
    pub triggering_obligation_oid: Option<Oid>,
    pub certificate_digest: [u8; 32],
}

impl LiquidityEnvelope {
    /// Canonical wire bytes verifiable offline by pure-`std` `fa-verify::solvency`.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.fixed(LIQUIDITY_ENVELOPE_FORMAT)
            .i32(self.as_of.0)
            .i32(self.horizon_end.0)
            .u8(self.ordering.tag())
            .i128(self.initial_cash)
            .list(&self.outflows, |w, o| {
                w.fixed(&o.obligation_oid.0)
                    .i32(o.due_date.0)
                    .i128(o.amount_mantissa);
            })
            .list(&self.inflows, |w, i| {
                w.fixed(&i.inflow_oid.0)
                    .i32(i.due_date.0)
                    .i128(i.amount_mantissa);
            })
            .list(&self.credit_lines, |w, c| {
                w.fixed(&c.facility_oid.0)
                    .i128(c.ceiling_mantissa)
                    .i32(c.available_from.0)
                    .i32(c.expires_on.0);
            })
            .list(&self.covenants, |w, f| {
                w.fixed(&f.covenant_oid.0)
                    .i128(f.min_cash_mantissa)
                    .i32(f.effective_from.0)
                    .i32(f.effective_through.0);
            })
            .opt(self.first_breach_date.as_ref(), |w, d| {
                w.i32(d.0);
            })
            .i128(self.min_headroom_mantissa)
            .i128(self.peak_deficit_mantissa)
            .opt(self.triggering_obligation_oid.as_ref(), |w, oid| {
                w.fixed(&oid.0);
            })
            .list(&self.points, |w, p| {
                w.i32(p.day.0)
                    .i128(p.opening_cash)
                    .i128(p.outflows)
                    .i128(p.inflows)
                    .i128(p.closing_cash)
                    .i128(p.credit_ceiling)
                    .i128(p.covenant_floor)
                    .i128(p.min_headroom);
            })
            .fixed(&self.certificate_digest);
        w.finish()
    }
    fn compute_digest(&self) -> Result<[u8; 32], LanternError> {
        let mut w = Writer::new();
        w.i32(self.as_of.0)
            .i32(self.horizon_end.0)
            .u8(self.ordering.tag())
            .i128(self.initial_cash)
            .list(&self.outflows, |w, o| {
                w.fixed(&o.obligation_oid.0)
                    .i32(o.due_date.0)
                    .i128(o.amount_mantissa);
            })
            .list(&self.inflows, |w, i| {
                w.fixed(&i.inflow_oid.0)
                    .i32(i.due_date.0)
                    .i128(i.amount_mantissa);
            })
            .list(&self.credit_lines, |w, c| {
                w.fixed(&c.facility_oid.0)
                    .i128(c.ceiling_mantissa)
                    .i32(c.available_from.0)
                    .i32(c.expires_on.0);
            })
            .list(&self.covenants, |w, f| {
                w.fixed(&f.covenant_oid.0)
                    .i128(f.min_cash_mantissa)
                    .i32(f.effective_from.0)
                    .i32(f.effective_through.0);
            })
            .opt(self.first_breach_date.as_ref(), |w, d| {
                w.i32(d.0);
            })
            .i128(self.min_headroom_mantissa)
            .i128(self.peak_deficit_mantissa)
            .opt(self.triggering_obligation_oid.as_ref(), |w, oid| {
                w.fixed(&oid.0);
            });
        let body = w.finish().map_err(|e| LanternError::Parameter {
            procedure: "solvency.cash_flow_test".into(),
            name: "liquidity_envelope".into(),
            message: format!("canonical envelope encode failed: {e}"),
        })?;
        let mut h = Hasher::new();
        h.update(LIQUIDITY_ENVELOPE_FORMAT);
        h.update(&body);
        Ok(h.finalize().0)
    }
}

/// Evaluate the exact discrete min-plus liquidity envelope over `[as_of, horizon_end]`
/// (`fa-r8zg.3`), using checked `i128` arithmetic and zero floating point.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_liquidity_envelope(
    procedure: &str,
    as_of: DateDay,
    horizon_end: DateDay,
    ordering: SameDayOrder,
    initial_cash: i128,
    outflows: &[ScheduledCashOutflow],
    inflows: &[ScheduledCashInflow],
    credit_lines: &[CreditLineFacility],
    covenants: &[CovenantFloor],
) -> Result<LiquidityEnvelope, LanternError> {
    if horizon_end < as_of {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "horizon_end".into(),
            message: format!("horizon_end {horizon_end} precedes as_of {as_of}"),
        });
    }
    let mut norm_outflows: Vec<ScheduledCashOutflow> = Vec::with_capacity(outflows.len());
    for o in outflows {
        if o.amount_mantissa <= 0 {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "outflows".into(),
                message: "scheduled outflow amount must be strictly positive".into(),
            });
        }
        if o.due_date <= horizon_end {
            norm_outflows.push(o.clone());
        }
    }
    norm_outflows.sort_by_key(|o| (o.due_date.max(as_of), o.obligation_oid));

    let mut norm_inflows: Vec<ScheduledCashInflow> = Vec::with_capacity(inflows.len());
    for i in inflows {
        if i.amount_mantissa <= 0 {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "inflows".into(),
                message: "scheduled inflow amount must be strictly positive".into(),
            });
        }
        if i.due_date >= as_of && i.due_date <= horizon_end {
            norm_inflows.push(i.clone());
        }
    }
    norm_inflows.sort_by_key(|i| (i.due_date, i.inflow_oid));

    let mut norm_lines = credit_lines.to_vec();
    for c in &norm_lines {
        if c.ceiling_mantissa < 0 || c.available_from > c.expires_on {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "credit_lines".into(),
                message: "invalid credit line ceiling or availability window".into(),
            });
        }
    }
    norm_lines.sort_by_key(|c| (c.available_from, c.expires_on, c.facility_oid));

    let mut norm_covenants = covenants.to_vec();
    for f in &norm_covenants {
        if f.min_cash_mantissa < 0 || f.effective_from > f.effective_through {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "covenants".into(),
                message: "invalid covenant floor or validity window".into(),
            });
        }
    }
    norm_covenants.sort_by_key(|f| (f.effective_from, f.effective_through, f.covenant_oid));

    let mut event_days = BTreeSet::new();
    event_days.insert(as_of);
    for o in &norm_outflows {
        event_days.insert(o.due_date.max(as_of));
    }
    for i in &norm_inflows {
        event_days.insert(i.due_date);
    }
    for c in &norm_lines {
        if c.available_from >= as_of && c.available_from <= horizon_end {
            event_days.insert(c.available_from);
        }
        if let Some(after_expiry) = c.expires_on.0.checked_add(1).map(DateDay)
            && after_expiry > as_of
            && after_expiry <= horizon_end
        {
            event_days.insert(after_expiry);
        }
    }
    for f in &norm_covenants {
        if f.effective_from >= as_of && f.effective_from <= horizon_end {
            event_days.insert(f.effective_from);
        }
        if let Some(after_cov) = f.effective_through.0.checked_add(1).map(DateDay)
            && after_cov > as_of
            && after_cov <= horizon_end
        {
            event_days.insert(after_cov);
        }
    }

    let mut outflows_by_day: BTreeMap<DateDay, Vec<&ScheduledCashOutflow>> = BTreeMap::new();
    for o in &norm_outflows {
        outflows_by_day
            .entry(o.due_date.max(as_of))
            .or_default()
            .push(o);
    }
    let mut inflows_by_day: BTreeMap<DateDay, i128> = BTreeMap::new();
    for i in &norm_inflows {
        let slot = inflows_by_day.entry(i.due_date).or_default();
        *slot = amount_sum(*slot, i.amount_mantissa, "envelope daily inflows")?;
    }

    let mut cash = initial_cash;
    let mut points = Vec::with_capacity(event_days.len());
    let mut first_breach_date: Option<DateDay> = None;
    let mut triggering_obligation_oid: Option<Oid> = None;
    let mut min_headroom_mantissa = i128::MAX;

    for day in event_days {
        let opening_cash = cash;
        let mut credit_ceiling = 0i128;
        for c in &norm_lines {
            if c.available_from <= day && day <= c.expires_on {
                credit_ceiling = amount_sum(
                    credit_ceiling,
                    c.ceiling_mantissa,
                    "envelope credit line sum",
                )?;
            }
        }
        let mut covenant_floor = 0i128;
        for f in &norm_covenants {
            if f.effective_from <= day && day <= f.effective_through {
                covenant_floor = covenant_floor.max(f.min_cash_mantissa);
            }
        }

        let day_outflows = outflows_by_day.get(&day).map(Vec::as_slice).unwrap_or(&[]);
        let mut outflow_total = 0i128;
        for o in day_outflows {
            outflow_total =
                amount_sum(outflow_total, o.amount_mantissa, "envelope daily outflows")?;
        }
        let inflow_total = inflows_by_day.get(&day).copied().unwrap_or(0);

        let headroom_of = |c: i128| -> Result<i128, LanternError> {
            let with_credit = amount_sum(c, credit_ceiling, "envelope cash plus credit")?;
            amount_difference(with_credit, covenant_floor, "envelope headroom")
        };

        let mut day_trigger: Option<Oid> = None;
        let min_headroom = match ordering {
            SameDayOrder::ConservativeOutflowsFirst => {
                // Step through outflows sequentially to pinpoint the exact triggering obligation.
                let mut running = opening_cash;
                let mut worst = headroom_of(running)?;
                for o in day_outflows {
                    running =
                        amount_difference(running, o.amount_mantissa, "envelope outflow step")?;
                    let h = headroom_of(running)?;
                    if h < 0 && day_trigger.is_none() {
                        day_trigger = Some(o.obligation_oid);
                    }
                    worst = worst.min(h);
                }
                let closing = amount_sum(running, inflow_total, "envelope closing cash")?;
                let eod_h = headroom_of(closing)?;
                cash = closing;
                worst.min(eod_h)
            }
            SameDayOrder::EndOfDayNet => {
                let after_in = amount_sum(opening_cash, inflow_total, "envelope inflow step")?;
                let mut running = after_in;
                for o in day_outflows {
                    running =
                        amount_difference(running, o.amount_mantissa, "envelope net outflow")?;
                    let h = headroom_of(running)?;
                    if h < 0 && day_trigger.is_none() {
                        day_trigger = Some(o.obligation_oid);
                    }
                }
                let eod_h = headroom_of(running)?;
                cash = running;
                eod_h
            }
        };

        if min_headroom < 0 && first_breach_date.is_none() {
            first_breach_date = Some(day);
            triggering_obligation_oid = day_trigger;
        }
        min_headroom_mantissa = min_headroom_mantissa.min(min_headroom);
        points.push(LiquidityEnvelopePoint {
            day,
            opening_cash,
            outflows: outflow_total,
            inflows: inflow_total,
            closing_cash: cash,
            credit_ceiling,
            covenant_floor,
            min_headroom,
        });
    }

    let peak_deficit_mantissa = if min_headroom_mantissa < 0 {
        amount_negated(min_headroom_mantissa, "envelope peak deficit")?
    } else {
        0
    };
    let mut envelope = LiquidityEnvelope {
        as_of,
        horizon_end,
        ordering,
        initial_cash,
        outflows: norm_outflows,
        inflows: norm_inflows,
        credit_lines: norm_lines,
        covenants: norm_covenants,
        points,
        first_breach_date,
        min_headroom_mantissa,
        peak_deficit_mantissa,
        triggering_obligation_oid,
        certificate_digest: [0; 32],
    };
    envelope.certificate_digest = envelope.compute_digest()?;
    Ok(envelope)
}

fn synthetic_obligation_oid(entry: VId, ordinal: u16, due_date: DateDay) -> Oid {
    let mut h = Hasher::new();
    h.update(b"fa:solvency-obligation-oid:v1");
    h.update(&entry.0.to_le_bytes());
    h.update(&ordinal.to_le_bytes());
    h.update(&due_date.0.to_le_bytes());
    Oid(h.finalize().0)
}

fn synthetic_tag_oid(domain: &[u8], tag: &str) -> Oid {
    let mut h = Hasher::new();
    h.update(domain);
    h.update(tag.as_bytes());
    Oid(h.finalize().0)
}

/// Per-(unit, optional entity) cash-flow solvency evaluation result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitCashFlowSolvency {
    pub unit_id: u32,
    pub entity: Option<VId>,
    pub as_of: DateDay,
    pub horizon_days: u32,
    pub horizon_end: DateDay,
    pub liquid_cash: i128,
    pub expected_inflows: i128,
    pub maturing_obligations: i128,
    pub maturing_commitments: i128,
    pub deferred_obligations: i128,
    pub disputed_obligations: i128,
    pub shortfall: i128,
    pub surplus: i128,
    pub selected_obligations: Vec<(VId, u16, DateDay, i128)>,
    pub liquidity_envelope: LiquidityEnvelope,
    pub closure_documents: Vec<Oid>,
    pub certificate_digest: [u8; 32],
}

impl UnitCashFlowSolvency {
    #[must_use]
    pub fn log_line(&self) -> String {
        let mut hex = String::with_capacity(64);
        for b in &self.certificate_digest {
            use core::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        format!(
            "solvency_cash_flow unit={} entity={:?} as_of={} horizon_days={} horizon_end={} liquid_cash={} expected_inflows={} maturing_obligations={} maturing_commitments={} deferred_obligations={} disputed_obligations={} shortfall={} certificate_digest={hex}",
            self.unit_id,
            self.entity.map(|v| v.0),
            self.as_of,
            self.horizon_days,
            self.horizon_end,
            self.liquid_cash,
            self.expected_inflows,
            self.maturing_obligations,
            self.maturing_commitments,
            self.deferred_obligations,
            self.disputed_obligations,
            self.shortfall,
        )
    }
}

/// Complete result of evaluating cash-flow solvency over a snapshot and
/// authenticated maturity schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CashFlowSolvencyReport {
    pub as_of: DateDay,
    pub horizon_days: u32,
    pub horizon_end: DateDay,
    pub schedule_digest: [u8; 32],
    pub units: BTreeMap<(u32, Option<VId>), UnitCashFlowSolvency>,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Debug)]
struct OpenLiabilityLeg {
    account: VId,
    unit: UnitId,
    entity: Option<VId>,
    original: i128,
    settled: i128,
    open: i128,
}

fn validate_evidence_refs(
    procedure: &str,
    snapshot: &Snapshot,
    what: &str,
    refs: &[EvidenceRef],
) -> Result<Vec<Oid>, LanternError> {
    if refs.is_empty() {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "evidence_refs".into(),
            message: format!("{what} requires at least one authenticating EvidenceRef"),
        });
    }
    let mut oids = Vec::with_capacity(refs.len());
    for ev in refs {
        if !snapshot.documents.contains_key(&ev.document_oid) {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "evidence_refs".into(),
                message: format!(
                    "{what} cites document {:02x?} not present in snapshot at known_at {}",
                    &ev.document_oid.0[..4],
                    snapshot.coordinate.known_at.0
                ),
            });
        }
        if fa_journal::evidence::document_oid(snapshot.coordinate.book_id, &ev.doc_commit)
            != ev.document_oid
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "evidence_refs".into(),
                message: format!(
                    "{what} document commitment does not match its book-scoped document locator"
                ),
            });
        }
        oids.push(ev.document_oid);
    }
    Ok(oids)
}

/// A solvency finding must retain its complete accounting basis. Reaching the
/// citation limit is a scope refusal, never permission to omit the entries or
/// documents that explain a reported shortfall.
fn cash_flow_citations(
    procedure: &str,
    accounts: BTreeSet<VId>,
    entries: BTreeSet<VId>,
    documents: &[Oid],
) -> Result<Vec<Cite>, LanternError> {
    let needed = accounts
        .len()
        .saturating_add(entries.len())
        .saturating_add(documents.len());
    if needed > MAX_CITES {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "scope".into(),
            message: format!(
                "the complete cash-flow solvency basis exceeds {MAX_CITES} citations; narrow the recorded/effective scope; no contributing account, entry, or schedule document is omitted"
            ),
        });
    }
    Ok(accounts
        .into_iter()
        .map(Cite::Account)
        .chain(entries.into_iter().map(Cite::Entry))
        .chain(documents.iter().copied().map(Cite::Document))
        .collect())
}

/// Extract an `AuthenticatedObligationSchedule` from inline
/// `fa:obligation-maturity:v1|v2` entry extensions when present on the snapshot.
/// Debit-side receivable schedules are deliberately excluded: their maturity
/// neither creates a liability nor guarantees an expected cash inflow.
#[cfg(test)]
pub(crate) fn schedule_from_inline_extensions(
    procedure: &str,
    snapshot: &Snapshot,
    as_of: DateDay,
) -> Result<Option<AuthenticatedObligationSchedule>, LanternError> {
    let live = snapshot.live_postings_through(Some(as_of))?;
    inline_obligations(
        procedure,
        snapshot,
        &CashFlowPosition {
            as_of,
            entries: live,
        },
    )
}

pub(crate) fn inline_obligations(
    procedure: &str,
    snapshot: &Snapshot,
    position: &CashFlowPosition<'_>,
) -> Result<Option<AuthenticatedObligationSchedule>, LanternError> {
    let mut any_inline = false;
    let mut obligations = Vec::new();
    let mut live: Vec<_> = position.entries.iter().collect();
    live.sort_by_key(|e| e.vid);
    let scope = crate::projection::entity_scope(live.iter().flat_map(|e| &e.entry.proposal.legs))?;

    for e in live {
        for (tag, bytes) in &e.entry.proposal.extensions {
            if *tag != OBLIGATION_MATURITY_EXT_TAG {
                continue;
            }
            any_inline = true;
            fa_model::obligation::validate_terms(bytes, &e.entry.proposal.legs).map_err(
                |(field, why)| LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "obligation_schedule".into(),
                    message: format!("inline maturity on entry {:032x}: {field} {why}", e.vid.0),
                },
            )?;
            let decoded = InlineObligationTerms::decode_list(bytes)?;
            for item in decoded {
                let idx = usize::from(item.ordinal);
                let Some(leg) = e.entry.proposal.legs.get(idx) else {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "obligation_schedule".into(),
                        message: format!(
                            "inline maturity on entry {:032x} names missing leg ordinal {}",
                            e.vid.0, item.ordinal
                        ),
                    });
                };
                if leg.side != Side::Credit {
                    continue;
                }
                let entity = crate::projection::scoped_entity(&scope, leg)?;
                obligations.push(ScheduledObligation {
                    entry: e.vid,
                    ordinal: item.ordinal,
                    account: leg.account_ref,
                    unit: leg.amount.unit,
                    entity,
                    status: item.status,
                    installments: item.installments,
                    evidence_refs: e.entry.proposal.evidence.clone(),
                });
            }
        }
    }

    if !any_inline {
        return Ok(None);
    }

    Ok(Some(AuthenticatedObligationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: snapshot.coordinate.book_id,
        known_at: snapshot.coordinate.known_at,
        as_of: position.as_of,
        unit_filter: None,
        entity_filter: None,
        obligations,
        commitments: Vec::new(),
        expected_inflows: Vec::new(),
    }))
}

/// Evaluate cash-flow solvency against an authenticated obligation/commitment
/// maturity schedule (`fa-5dpd`).
#[cfg(test)]
pub(crate) fn evaluate_cash_flow_solvency(
    procedure: &str,
    snapshot: &Snapshot,
    book: &BookContext,
    horizon_days: u32,
    schedule: &AuthenticatedObligationSchedule,
    work: &mut Meter<'_>,
) -> Result<CashFlowSolvencyReport, LanternError> {
    let position = CashFlowPosition::select(snapshot, 6)?;
    evaluate_cash_flow_position(
        procedure,
        snapshot,
        book,
        horizon_days,
        schedule,
        work,
        position,
    )
}

pub(crate) fn evaluate_cash_flow_position(
    procedure: &str,
    snapshot: &Snapshot,
    book: &BookContext,
    horizon_days: u32,
    schedule: &AuthenticatedObligationSchedule,
    work: &mut Meter<'_>,
    position: CashFlowPosition<'_>,
) -> Result<CashFlowSolvencyReport, LanternError> {
    if schedule.schema_version != SCHEDULE_SCHEMA_VERSION {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "schema_version".into(),
            message: format!(
                "unsupported obligation schedule schema_version {} (expected {})",
                schedule.schema_version, SCHEDULE_SCHEMA_VERSION
            ),
        });
    }
    let as_of = position.as_of;
    // The position is judged as it stood on `as_of`: supersession nets
    // within that window, so a reversal dated later leaves the obligation
    // that was open on the day, and a payment dated later neither relieves
    // an obligation nor spends cash that the fold counted.
    let mut all_live = position.entries;
    all_live.sort_by_key(|e| e.vid);
    if schedule.book_id != snapshot.coordinate.book_id {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "book_id".into(),
            message: "obligation schedule book_id does not match snapshot book_id".into(),
        });
    }
    if schedule.known_at != snapshot.coordinate.known_at {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "known_at".into(),
            message: format!(
                "obligation schedule known_at {} does not match snapshot known_at {}",
                schedule.known_at.0, snapshot.coordinate.known_at.0
            ),
        });
    }
    if schedule.as_of != as_of {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "as_of".into(),
            message: format!(
                "obligation schedule as_of {} does not match snapshot effective date {}",
                schedule.as_of, as_of
            ),
        });
    }

    let horizon_end = checked_horizon_end(procedure, as_of, horizon_days)?;
    let cash_accounts = snapshot.role_population(procedure)?;
    let scope =
        crate::projection::entity_scope(all_live.iter().flat_map(|e| &e.entry.proposal.legs))?;

    // 1. Fold liquid cash at `as_of` and collect booked liability credit legs
    // at `as_of`, plus live settlement applications (`leg.settles`) from
    // non-PENDING entries effective through `as_of`: an obligation is judged
    // open as of the day, as the cash beside it is counted.
    let mut cash_by_scope: BTreeMap<(u32, Option<VId>), i128> = BTreeMap::new();
    let mut scope_accounts: BTreeMap<(u32, Option<VId>), BTreeSet<VId>> = BTreeMap::new();
    let mut scope_entries: BTreeMap<(u32, Option<VId>), BTreeSet<VId>> = BTreeMap::new();
    let mut liability_legs: BTreeMap<(VId, u16), OpenLiabilityLeg> = BTreeMap::new();
    let mut seen_settlement_edges: BTreeSet<(VId, usize, VId, u16)> = BTreeSet::new();
    let mut pending_settlements: Vec<(VId, u16, UnitId, i128)> = Vec::new();
    let mut population = 0u64;

    for e in &all_live {
        work.entry()?;
        // SnapshotEntry::posts() already excludes EntryClass::PENDING, but guard
        // explicitly so a pending reservation never relieves an obligation.
        if e.entry.proposal.class == EntryClass::PENDING {
            continue;
        }
        let eff = e.entry.proposal.effective_date;
        for (idx, leg) in e.entry.proposal.legs.iter().enumerate() {
            work.leg()?;
            let ordinal = u16::try_from(idx).map_err(|_| LanternError::Parameter {
                procedure: procedure.into(),
                name: "ordinal".into(),
                message: "leg index exceeds u16::MAX".into(),
            })?;
            let entity = crate::projection::scoped_entity(&scope, leg)?;
            if let Some(filter_u) = schedule.unit_filter
                && leg.amount.unit != filter_u
            {
                continue;
            }
            if let Some(filter_e) = schedule.entity_filter
                && entity != Some(filter_e)
            {
                continue;
            }
            let Some(acct) = snapshot.accounts.get(&leg.account_ref) else {
                continue;
            };
            let at = AccountType(acct.account_type);
            let signed = signed_leg(leg.side, leg.amount.mantissa)?;
            let key = (leg.amount.unit.0, entity);

            if eff <= as_of && cash_accounts.contains(&leg.account_ref) {
                population = population.saturating_add(1);
                let cell = cash_by_scope.entry(key).or_default();
                *cell = cell
                    .checked_add(signed)
                    .ok_or(LanternError::Overflow("cash_flow_test cash fold"))?;
                scope_accounts
                    .entry(key)
                    .or_default()
                    .insert(leg.account_ref);
                scope_entries.entry(key).or_default().insert(e.vid);
            } else if at == AccountType::LIABILITY {
                if eff <= as_of && leg.side == Side::Credit {
                    population = population.saturating_add(1);
                    let mag = amount_magnitude(leg.amount.mantissa, "liability credit")?;
                    if mag > 0 {
                        liability_legs.insert(
                            (e.vid, ordinal),
                            OpenLiabilityLeg {
                                account: leg.account_ref,
                                unit: leg.amount.unit,
                                entity,
                                original: mag,
                                settled: 0,
                                open: mag,
                            },
                        );
                        scope_accounts
                            .entry(key)
                            .or_default()
                            .insert(leg.account_ref);
                        scope_entries.entry(key).or_default().insert(e.vid);
                    }
                } else if eff <= as_of && leg.side == Side::Debit {
                    // Collect explicit settlement links (`leg.settles`) so each
                    // payment is applied once to its target obligation.
                    for s in &leg.settles {
                        let edge_key = (e.vid, idx, s.target.vid, s.ordinal);
                        if !seen_settlement_edges.insert(edge_key) {
                            return Err(LanternError::Parameter {
                                procedure: procedure.into(),
                                name: "settlements".into(),
                                message: format!(
                                    "duplicate settlement link in entry {:032x} targeting ({:032x}, {})",
                                    e.vid.0, s.target.vid.0, s.ordinal
                                ),
                            });
                        }
                        let take = amount_magnitude(s.amount.mantissa, "settlement amount")?;
                        pending_settlements.push((s.target.vid, s.ordinal, s.amount.unit, take));
                        scope_entries.entry(key).or_default().insert(e.vid);
                    }
                }
            }
        }
    }

    // Apply each live settlement exactly once against its target liability leg.
    for (target_vid, target_ord, settle_unit, take) in pending_settlements {
        work.compare(1)?;
        let Some(target) = liability_legs.get_mut(&(target_vid, target_ord)) else {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "settlements".into(),
                message: format!(
                    "settlement targets unknown or out-of-scope liability leg ({:032x}, {target_ord})",
                    target_vid.0
                ),
            });
        };
        if target.unit != settle_unit {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "settlements".into(),
                message: format!(
                    "settlement unit {} does not match liability leg ({:032x}, {target_ord}) unit {}",
                    settle_unit.0, target_vid.0, target.unit.0
                ),
            });
        }
        let new_settled = amount_sum(target.settled, take, "liability settled sum")?;
        if new_settled > target.original {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "settlements".into(),
                message: format!(
                    "settlements {new_settled} exceed original liability {} on ({:032x}, {target_ord})",
                    target.original, target_vid.0
                ),
            });
        }
        target.settled = new_settled;
        target.open = amount_difference(target.original, new_settled, "liability open amount")?;
    }

    // 2. Validate `schedule.obligations` completeness and uniqueness against
    // open liability legs at `as_of`.
    let mut scheduled_by_leg: BTreeMap<(VId, u16), &ScheduledObligation> = BTreeMap::new();
    for ob in &schedule.obligations {
        work.compare(1)?;
        if let Some(filter_u) = schedule.unit_filter
            && ob.unit != filter_u
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "obligations".into(),
                message: format!(
                    "scheduled obligation ({:032x}, {}) has unit {} outside unit_filter {}",
                    ob.entry.0, ob.ordinal, ob.unit.0, filter_u.0
                ),
            });
        }
        if let Some(filter_e) = schedule.entity_filter
            && ob.entity != Some(filter_e)
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "obligations".into(),
                message: format!(
                    "scheduled obligation ({:032x}, {}) entity {:?} is outside entity_filter {:?}",
                    ob.entry.0, ob.ordinal, ob.entity, filter_e
                ),
            });
        }
        if scheduled_by_leg
            .insert((ob.entry, ob.ordinal), ob)
            .is_some()
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "obligations".into(),
                message: format!(
                    "duplicate scheduled obligation for leg ({:032x}, {})",
                    ob.entry.0, ob.ordinal
                ),
            });
        }
    }

    // Every open liability leg (`open > 0`) must appear in `scheduled_by_leg`.
    for (&leg_key, open_leg) in &liability_legs {
        if open_leg.open > 0 && !scheduled_by_leg.contains_key(&leg_key) {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "obligations".into(),
                message: format!(
                    "incomplete obligation schedule: open liability leg ({:032x}, {}) with remaining amount {} is omitted",
                    leg_key.0.0, leg_key.1, open_leg.open
                ),
            });
        }
    }

    #[derive(Default)]
    struct ScopeAccum {
        maturing_obligations: i128,
        deferred_obligations: i128,
        disputed_obligations: i128,
        maturing_commitments: i128,
        expected_inflows: i128,
        selected_obligations: Vec<(VId, u16, DateDay, i128)>,
        envelope_commitments: Vec<ScheduledCashOutflow>,
        envelope_inflows: Vec<ScheduledCashInflow>,
        docs: BTreeSet<Oid>,
    }

    let mut accum_by_scope: BTreeMap<(u32, Option<VId>), ScopeAccum> = BTreeMap::new();
    // Retain the exact contractual remainder at every due date, including
    // dates beyond this horizon. A linked commitment can duplicate only the
    // payment that this schedule actually represents after settlement relief.
    let mut remaining_installments: BTreeMap<(VId, u16, DateDay), i128> = BTreeMap::new();

    for (&(entry_vid, ordinal), ob) in &scheduled_by_leg {
        work.compare(1)?;
        let Some(open_leg) = liability_legs.get(&(entry_vid, ordinal)) else {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "obligations".into(),
                message: format!(
                    "scheduled obligation ({:032x}, {ordinal}) does not match any liability leg at as_of",
                    entry_vid.0
                ),
            });
        };
        if ob.account != open_leg.account
            || ob.unit != open_leg.unit
            || ob.entity != open_leg.entity
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "obligations".into(),
                message: format!(
                    "scheduled obligation ({:032x}, {ordinal}) metadata (account/unit/entity) mismatches booked leg",
                    entry_vid.0
                ),
            });
        }
        let doc_oids = validate_evidence_refs(
            procedure,
            snapshot,
            "scheduled obligation",
            &ob.evidence_refs,
        )?;
        let key = (ob.unit.0, ob.entity);
        let acc = accum_by_scope.entry(key).or_default();
        acc.docs.extend(doc_oids);

        if open_leg.open == 0 {
            continue;
        }

        match ob.status {
            ObligationStatus::MissingMaturity => {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "obligations".into(),
                    message: format!(
                        "obligation ({:032x}, {ordinal}) has MissingMaturity; cash-flow solvency refuses to assume missing maturity is immediately due",
                        entry_vid.0
                    ),
                });
            }
            ObligationStatus::Disputed { .. } => {
                acc.disputed_obligations = amount_sum(
                    acc.disputed_obligations,
                    open_leg.open,
                    "disputed obligations sum",
                )?;
            }
            ObligationStatus::Contractual => {
                if ob.installments.is_empty() {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "installments".into(),
                        message: format!(
                            "contractual obligation ({:032x}, {ordinal}) has empty installments",
                            entry_vid.0
                        ),
                    });
                }
                let mut sorted_inst = ob.installments.clone();
                sorted_inst.sort_by_key(|i| i.due_date);
                let mut inst_total = 0i128;
                for inst in &sorted_inst {
                    if inst.amount <= 0 {
                        return Err(LanternError::Parameter {
                            procedure: procedure.into(),
                            name: "installments".into(),
                            message: "installment amount must be > 0".into(),
                        });
                    }
                    inst_total = amount_sum(inst_total, inst.amount, "installment sum")?;
                }

                // Installments may state either the original schedule (`inst_total == open_leg.original`,
                // from which `open_leg.settled` is relieved once in chronological order) or the exact
                // remaining schedule at `as_of` (`inst_total == open_leg.open`). Any other sum is refused.
                let mut to_relieve = if inst_total == open_leg.open {
                    0i128
                } else if inst_total == open_leg.original {
                    open_leg.settled
                } else {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "installments".into(),
                        message: format!(
                            "obligation ({:032x}, {ordinal}) installments sum to {inst_total}, matching neither open {} nor original {}",
                            entry_vid.0, open_leg.open, open_leg.original
                        ),
                    });
                };

                for inst in sorted_inst {
                    let relieved = to_relieve.min(inst.amount);
                    to_relieve = amount_difference(to_relieve, relieved, "installment relief")?;
                    let remaining =
                        amount_difference(inst.amount, relieved, "installment remaining")?;
                    if remaining == 0 {
                        continue;
                    }
                    let due = remaining_installments
                        .entry((entry_vid, ordinal, inst.due_date))
                        .or_default();
                    *due = amount_sum(*due, remaining, "remaining installments by due date")?;
                    if inst.due_date <= horizon_end {
                        acc.maturing_obligations = amount_sum(
                            acc.maturing_obligations,
                            remaining,
                            "maturing obligations sum",
                        )?;
                        acc.selected_obligations.push((
                            entry_vid,
                            ordinal,
                            inst.due_date,
                            remaining,
                        ));
                    } else {
                        acc.deferred_obligations = amount_sum(
                            acc.deferred_obligations,
                            remaining,
                            "deferred obligations sum",
                        )?;
                    }
                }
            }
        }
    }

    // 3. Process declared commitments. A linked commitment is a duplicate only
    // after it matches one exact remaining contractual payment, not merely a
    // liability leg that happens to appear in the schedule.
    let mut seen_commitments: BTreeSet<&str> = BTreeSet::new();
    let mut seen_settled_installments: BTreeSet<(VId, u16, DateDay)> = BTreeSet::new();
    for c in &schedule.commitments {
        work.compare(1)?;
        if c.commitment_id.trim().is_empty() || !seen_commitments.insert(c.commitment_id.as_str()) {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "commitments".into(),
                message: format!("empty or duplicate commitment_id `{}`", c.commitment_id),
            });
        }
        if c.amount.mantissa <= 0 {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "commitments".into(),
                message: format!("commitment `{}` amount must be > 0", c.commitment_id),
            });
        }
        if let Some(filter_u) = schedule.unit_filter
            && c.amount.unit != filter_u
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "commitments".into(),
                message: format!(
                    "commitment `{}` unit {} is outside unit_filter {}",
                    c.commitment_id, c.amount.unit.0, filter_u.0
                ),
            });
        }
        if let Some(filter_e) = schedule.entity_filter
            && c.entity != Some(filter_e)
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "commitments".into(),
                message: format!(
                    "commitment `{}` entity {:?} is outside entity_filter {:?}",
                    c.commitment_id, c.entity, filter_e
                ),
            });
        }
        let doc_oids =
            validate_evidence_refs(procedure, snapshot, "declared commitment", &c.evidence_refs)?;
        let key = (c.amount.unit.0, c.entity);
        let acc = accum_by_scope.entry(key).or_default();
        acc.docs.extend(doc_oids);

        if let Some(target_leg) = c.settles_entry {
            let Some(obligation) = scheduled_by_leg.get(&target_leg) else {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "commitments".into(),
                    message: format!(
                        "commitment `{}` targets unknown or unscheduled liability leg ({:032x}, {})",
                        c.commitment_id, target_leg.0.0, target_leg.1
                    ),
                });
            };
            if c.amount.unit != obligation.unit || c.entity != obligation.entity {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "commitments".into(),
                    message: format!(
                        "commitment `{}` unit/entity do not match scheduled liability leg ({:032x}, {})",
                        c.commitment_id, target_leg.0.0, target_leg.1
                    ),
                });
            }
            if obligation.status != ObligationStatus::Contractual {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "commitments".into(),
                    message: format!(
                        "commitment `{}` targets a non-contractual liability leg ({:032x}, {})",
                        c.commitment_id, target_leg.0.0, target_leg.1
                    ),
                });
            }
            let installment = (target_leg.0, target_leg.1, c.due_date);
            let Some(&remaining) = remaining_installments.get(&installment) else {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "commitments".into(),
                    message: format!(
                        "commitment `{}` has no remaining contractual installment on {} for liability leg ({:032x}, {})",
                        c.commitment_id, c.due_date, target_leg.0.0, target_leg.1
                    ),
                });
            };
            if c.amount.mantissa != remaining {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "commitments".into(),
                    message: format!(
                        "commitment `{}` amount {} does not equal remaining contractual amount {remaining} due on {} for liability leg ({:032x}, {})",
                        c.commitment_id,
                        c.amount.mantissa,
                        c.due_date,
                        target_leg.0.0,
                        target_leg.1
                    ),
                });
            }
            if !seen_settled_installments.insert(installment) {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "commitments".into(),
                    message: format!(
                        "multiple commitments target the same installment on {} for liability leg ({:032x}, {})",
                        c.due_date, target_leg.0.0, target_leg.1
                    ),
                });
            }
            // This exact payment is already included among the liability's
            // maturing or deferred installments; do not count it again.
            continue;
        }
        if c.due_date <= horizon_end {
            acc.maturing_commitments = amount_sum(
                acc.maturing_commitments,
                c.amount.mantissa,
                "maturing commitments sum",
            )?;
            acc.envelope_commitments.push(ScheduledCashOutflow {
                obligation_oid: synthetic_tag_oid(
                    b"fa:solvency-commitment-oid:v1",
                    &c.commitment_id,
                ),
                due_date: c.due_date,
                amount_mantissa: c.amount.mantissa,
            });
        }
    }

    // 4. Process expected inflows (tracked separately from `liquid_cash`).
    let mut seen_inflows: BTreeSet<&str> = BTreeSet::new();
    for inf in &schedule.expected_inflows {
        work.compare(1)?;
        if inf.inflow_id.trim().is_empty() || !seen_inflows.insert(inf.inflow_id.as_str()) {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "expected_inflows".into(),
                message: format!("empty or duplicate inflow_id `{}`", inf.inflow_id),
            });
        }
        if inf.amount.mantissa <= 0 {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "expected_inflows".into(),
                message: format!("expected inflow `{}` amount must be > 0", inf.inflow_id),
            });
        }
        if let Some(filter_u) = schedule.unit_filter
            && inf.amount.unit != filter_u
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "expected_inflows".into(),
                message: format!(
                    "expected inflow `{}` unit {} is outside unit_filter {}",
                    inf.inflow_id, inf.amount.unit.0, filter_u.0
                ),
            });
        }
        if let Some(filter_e) = schedule.entity_filter
            && inf.entity != Some(filter_e)
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "expected_inflows".into(),
                message: format!(
                    "expected inflow `{}` entity {:?} is outside entity_filter {:?}",
                    inf.inflow_id, inf.entity, filter_e
                ),
            });
        }
        let doc_oids =
            validate_evidence_refs(procedure, snapshot, "expected inflow", &inf.evidence_refs)?;
        let key = (inf.amount.unit.0, inf.entity);
        let acc = accum_by_scope.entry(key).or_default();
        acc.docs.extend(doc_oids);
        if inf.due_date >= as_of && inf.due_date <= horizon_end {
            acc.expected_inflows = amount_sum(
                acc.expected_inflows,
                inf.amount.mantissa,
                "expected inflows sum",
            )?;
            acc.envelope_inflows.push(ScheduledCashInflow {
                inflow_oid: synthetic_tag_oid(b"fa:solvency-inflow-oid:v1", &inf.inflow_id),
                due_date: inf.due_date,
                amount_mantissa: inf.amount.mantissa,
            });
        }
    }

    let schedule_digest = schedule.schedule_digest()?;
    let mut all_scopes: BTreeSet<(u32, Option<VId>)> = BTreeSet::new();
    all_scopes.extend(cash_by_scope.keys().copied());
    all_scopes.extend(accum_by_scope.keys().copied());

    let mut units = BTreeMap::new();
    let mut findings = Vec::new();

    for key @ (unit_id, entity) in all_scopes {
        work.compare(1)?;
        let raw_cash = cash_by_scope.get(&key).copied().unwrap_or(0);
        let liquid_cash = raw_cash.max(0);
        let acc = accum_by_scope.remove(&key).unwrap_or_default();
        let total_due = amount_sum(
            acc.maturing_obligations,
            acc.maturing_commitments,
            "total maturing obligations and commitments",
        )?;
        let total_liquidity = amount_sum(
            liquid_cash,
            acc.expected_inflows,
            "total liquidity and inflows",
        )?;
        let (shortfall, surplus) = if total_due > total_liquidity {
            (
                amount_difference(total_due, total_liquidity, "cash_flow shortfall")?,
                0,
            )
        } else {
            (
                0,
                amount_difference(total_liquidity, total_due, "cash_flow surplus")?,
            )
        };

        let closure_documents: Vec<Oid> = acc.docs.into_iter().collect();
        let certificate_digest = {
            let mut w = Writer::new();
            w.fixed(&schedule_digest)
                .fixed(&snapshot.inputs_digest)
                .u32(unit_id)
                .opt(entity.as_ref(), |w, e| {
                    w.u128(e.0);
                })
                .i32(as_of.0)
                .u32(horizon_days)
                .i32(horizon_end.0)
                .i128(liquid_cash)
                .i128(acc.expected_inflows)
                .i128(acc.maturing_obligations)
                .i128(acc.maturing_commitments)
                .i128(acc.deferred_obligations)
                .i128(acc.disputed_obligations)
                .i128(shortfall)
                .i128(surplus);
            let bytes = w.finish()?;
            let mut h = Hasher::new();
            h.update(SOLVENCY_CLOSURE_DOMAIN);
            h.update(&bytes);
            h.finalize().0
        };

        if shortfall > 0 {
            let cites = cash_flow_citations(
                procedure,
                scope_accounts.remove(&key).unwrap_or_default(),
                scope_entries.remove(&key).unwrap_or_default(),
                &closure_documents,
            )?;
            let scale = crate::unit_scale(book, unit_id)?;
            findings.push(finding(
                procedure,
                Severity::High,
                Statistic {
                    name: "cash_flow_shortfall".into(),
                    value: shortfall,
                    scale,
                    population: population.max(1),
                },
                cites,
                format!(
                    "unit {unit_id} cash-flow insolvent over {horizon_days}-day horizon ({as_of}..={horizon_end}): liquid_cash={liquid_cash}, expected_inflows={}, maturing_obligations={}, maturing_commitments={}, deferred_obligations={}, disputed_obligations={}, shortfall={shortfall} (maturity_basis=authenticated_schedule)",
                    acc.expected_inflows,
                    acc.maturing_obligations,
                    acc.maturing_commitments,
                    acc.deferred_obligations,
                    acc.disputed_obligations,
                ),
            ));
        }

        let mut envelope_outflows: Vec<ScheduledCashOutflow> = acc
            .selected_obligations
            .iter()
            .map(|&(entry, ord, due, amt)| ScheduledCashOutflow {
                obligation_oid: synthetic_obligation_oid(entry, ord, due),
                due_date: due,
                amount_mantissa: amt,
            })
            .collect();
        envelope_outflows.extend(acc.envelope_commitments);
        let liquidity_envelope = evaluate_liquidity_envelope(
            procedure,
            as_of,
            horizon_end,
            SameDayOrder::ConservativeOutflowsFirst,
            liquid_cash,
            &envelope_outflows,
            &acc.envelope_inflows,
            &[],
            &[],
        )?;

        units.insert(
            key,
            UnitCashFlowSolvency {
                unit_id,
                entity,
                as_of,
                horizon_days,
                horizon_end,
                liquid_cash,
                expected_inflows: acc.expected_inflows,
                maturing_obligations: acc.maturing_obligations,
                maturing_commitments: acc.maturing_commitments,
                deferred_obligations: acc.deferred_obligations,
                disputed_obligations: acc.disputed_obligations,
                shortfall,
                surplus,
                selected_obligations: acc.selected_obligations,
                liquidity_envelope,
                closure_documents,
                certificate_digest,
            },
        );
    }

    Ok(CashFlowSolvencyReport {
        as_of,
        horizon_days,
        horizon_end,
        schedule_digest,
        units,
        findings,
    })
}

/// Unscheduled fallback used only when no authenticated maturity schedule or
/// inline `fa:obligation-maturity:v1|v2` terms are supplied. Explicitly labels the
/// finding `maturity_basis=unscheduled_book_liability_screen` so missing
/// maturity is never presented as a contractual maturity-schedule conclusion.
pub(crate) fn run_unscheduled_book_screen(
    procedure: &str,
    version: u16,
    snapshot: &Snapshot,
    book: &BookContext,
    horizon_days: u32,
    work: &mut Meter<'_>,
    position: CashFlowPosition<'_>,
) -> Result<Vec<Finding>, LanternError> {
    let cash = snapshot.role_population(procedure)?;
    let ref_date = position.as_of;
    checked_horizon_end(procedure, ref_date, horizon_days)?;
    // A balance screen has no contractual maturities from which to project a
    // future position. Judge cash and liabilities at the same effective cutoff:
    // a later payment cannot relieve debt while leaving its spent cash here,
    // and a later reversal or new borrowing cannot change the earlier position.
    let mut visit = position.entries;
    visit.sort_by_key(|e| e.vid);

    // Version 5 deliberately judged the whole book per unit. Preserve that
    // retained interpretation; version 6 uses the scheduled evaluator's exact
    // entity normalization, so another entity cannot supply this one's cash.
    let entity_scope = if version >= 6 {
        Some(crate::projection::entity_scope(
            visit.iter().flat_map(|entry| &entry.entry.proposal.legs),
        )?)
    } else {
        None
    };
    #[derive(Default)]
    struct Cell {
        cash: BTreeMap<VId, i128>,
        liabilities: BTreeMap<VId, i128>,
        accounts: BTreeSet<VId>,
        entries: BTreeSet<VId>,
        population: u64,
    }
    let mut cells = BTreeMap::<(u32, Option<VId>), Cell>::new();
    let mut population = 0u64;

    // A cash account holds the Asset role only, so no leg is both.
    for e in &visit {
        work.entry()?;
        for leg in &e.entry.proposal.legs {
            work.leg()?;
            let entity = match &entity_scope {
                Some(scope) => crate::projection::scoped_entity(scope, leg)?,
                None => None,
            };
            let Some(acct) = snapshot.accounts.get(&leg.account_ref) else {
                continue;
            };
            let is_cash = cash.contains(&leg.account_ref);
            if !is_cash && AccountType(acct.account_type) != AccountType::LIABILITY {
                continue;
            }
            let cell = cells.entry((leg.amount.unit.0, entity)).or_default();
            let signed = signed_leg(leg.side, leg.amount.mantissa)?;
            if is_cash {
                let c = cell.cash.entry(leg.account_ref).or_default();
                *c = c
                    .checked_add(signed)
                    .ok_or(LanternError::Overflow("cash_flow_test cash fold"))?;
            } else {
                let l = cell.liabilities.entry(leg.account_ref).or_default();
                *l = l
                    .checked_add(signed)
                    .ok_or(LanternError::Overflow("cash_flow_test liability fold"))?;
            }
            population = population.saturating_add(1);
            cell.population = cell.population.saturating_add(1);
            cell.accounts.insert(leg.account_ref);
            cell.entries.insert(e.vid);
        }
    }

    let mut out = Vec::new();
    for ((unit_id, entity), cell) in cells {
        work.compare(1)?;
        let mut liquid_cash = 0i128;
        for net in cell.cash.values() {
            liquid_cash = liquid_cash
                .checked_add(*net)
                .ok_or(LanternError::Overflow("cash_flow_test liquid_cash sum"))?;
        }
        // Net every cash account within this unit and entity before flooring
        // available cash at zero. Dropping overdrafts first overstates cash.
        // This remains an unscheduled screen: it invents no maturity.
        let liquid_cash = liquid_cash.max(0);
        let mut book_liabilities = 0i128;
        for &net in cell.liabilities.values() {
            if net < 0 {
                book_liabilities = book_liabilities
                    .checked_add(amount_negated(net, "cash_flow_test obligation")?)
                    .ok_or(LanternError::Overflow("cash_flow_test obligations sum"))?;
            }
        }
        if book_liabilities > liquid_cash {
            let shortfall = book_liabilities
                .checked_sub(liquid_cash)
                .ok_or(LanternError::Overflow("cash_flow_test shortfall"))?;
            let cites = cash_flow_citations(procedure, cell.accounts, cell.entries, &[])?;
            let scale = crate::unit_scale(book, unit_id)?;
            let subject = if entity_scope.is_some() {
                format!(
                    "unit {unit_id} legal_entity={}",
                    entity.map_or_else(|| "unassigned".into(), |value| format!("{:032x}", value.0)),
                )
            } else {
                format!("unit {unit_id}")
            };
            out.push(finding(
                procedure,
                Severity::High,
                Statistic {
                    name: "cash_flow_shortfall".into(),
                    value: shortfall,
                    scale,
                    population: if entity_scope.is_some() {
                        cell.population.max(1)
                    } else {
                        population.max(1)
                    },
                },
                cites,
                format!(
                    "{subject} as-of liquidity screen at {ref_date}: liquid_cash={liquid_cash}, book_liabilities={book_liabilities}, shortfall={shortfall} (maturity_basis=unscheduled_book_liability_screen; no authenticated maturity schedule declared; no contractual maturity conclusion for the {horizon_days}-day horizon)"
                ),
            ));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Balance-sheet solvency valuation inputs (plan §11.6, FA-EVID-L52, fa-8j3g)
// ---------------------------------------------------------------------------

/// The valuation inputs' types and codec live in fa-model, where the kernel
/// validates extension 34 before an entry carrying it posts (`fa-8j3g`).
pub use fa_model::valuation::{
    InlineValuationTerms, ValuationApplicabilityLaw, ValuationBasisLaw, ValuationSubject,
};

/// One typed, attributable, dated valuation input in an [`AuthenticatedValuationSchedule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredValuationInput {
    pub valuation_id: String,
    pub subject: ValuationSubject,
    pub entity: Option<VId>,
    pub unit: UnitId,
    pub basis_law: ValuationBasisLaw,
    pub applicability: ValuationApplicabilityLaw,
    pub signed_amount: i128,
    pub recorded_at: CommitSeq,
    pub authority: VId,
    pub supersedes: Option<String>,
    pub evidence_refs: Vec<EvidenceRef>,
}

/// Versioned, authenticated valuation adjustment schedule bound to a snapshot
/// coordinate (`book_id`, `known_at`, `as_of`) and caller scope (`fa-8j3g`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedValuationSchedule {
    pub schema_version: u16,
    pub book_id: Id128,
    pub known_at: CommitSeq,
    pub as_of: DateDay,
    pub caller_principal: VId,
    pub unit_filter: Option<UnitId>,
    pub entity_filter: Option<VId>,
    pub valuations: Vec<DeclaredValuationInput>,
}

impl AuthenticatedValuationSchedule {
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.u16(self.schema_version)
            .fixed(&self.book_id.0)
            .u64(self.known_at.0)
            .i32(self.as_of.0)
            .u128(self.caller_principal.0)
            .opt(self.unit_filter.as_ref(), |w, u| {
                w.u32(u.0);
            })
            .opt(self.entity_filter.as_ref(), |w, e| {
                w.u128(e.0);
            })
            .list(&self.valuations, |w, v| {
                w.str(&v.valuation_id).u8(v.subject.tag());
                match v.subject {
                    ValuationSubject::Account(acct) => {
                        w.u128(acct.0);
                    }
                    ValuationSubject::Instrument {
                        instrument,
                        carrying_account,
                    } => {
                        w.u128(instrument.0).u128(carrying_account.0);
                    }
                }
                w.opt(v.entity.as_ref(), |w, e| {
                    w.u128(e.0);
                })
                .u32(v.unit.0)
                .u8(v.basis_law.tag())
                .u8(v.applicability.tag());
                match v.applicability {
                    ValuationApplicabilityLaw::ExactAsOf { effective_date } => {
                        w.i32(effective_date.0);
                    }
                    ValuationApplicabilityLaw::EffectiveWindow {
                        effective_from,
                        effective_through,
                    } => {
                        w.i32(effective_from.0).i32(effective_through.0);
                    }
                }
                w.i128(v.signed_amount)
                    .u64(v.recorded_at.0)
                    .u128(v.authority.0)
                    .opt(v.supersedes.as_ref(), |w, s| {
                        w.str(s);
                    })
                    .list(&v.evidence_refs, |w, ev| {
                        w.fixed(&ev.document_oid.0)
                            .fixed(&ev.doc_commit)
                            .u8(ev.role);
                    });
            });
        w.finish()
    }

    pub fn schedule_digest(&self) -> Result<[u8; 32], EncodeError> {
        let bytes = self.encode()?;
        let mut h = Hasher::new();
        h.update(VALUATION_SCHEDULE_DOMAIN);
        h.update(&bytes);
        Ok(h.finalize().0)
    }
}

/// Exact audit record of an applied valuation input retained in the solvency report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedValuationRecord {
    pub valuation_id: String,
    pub subject: ValuationSubject,
    pub carrying_account: VId,
    pub unit_id: u32,
    pub entity: Option<VId>,
    pub basis_law: ValuationBasisLaw,
    pub applicability: ValuationApplicabilityLaw,
    pub book_signed_basis: i128,
    pub valued_signed_basis: i128,
    pub effective_delta: i128,
    pub recorded_at: CommitSeq,
    pub authority: VId,
    pub superseded_ids: Vec<String>,
    pub evidence_documents: Vec<Oid>,
}

/// Per-(unit, optional entity) balance-sheet solvency evaluation result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitBalanceSheetSolvency {
    pub unit_id: u32,
    pub entity: Option<VId>,
    pub as_of: DateDay,
    pub haircut_bps: i64,
    pub book_asset_basis: i128,
    pub valued_asset_basis: i128,
    pub adjusted_assets: i128,
    pub book_liabilities: i128,
    pub valued_liabilities: i128,
    pub deficit: i128,
    pub surplus: i128,
    pub applied_valuations: Vec<AppliedValuationRecord>,
    pub closure_documents: Vec<Oid>,
    pub certificate_digest: [u8; 32],
}

impl UnitBalanceSheetSolvency {
    #[must_use]
    pub fn log_line(&self) -> String {
        let mut hex = String::with_capacity(64);
        for b in &self.certificate_digest {
            use core::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let ids: Vec<&str> = self
            .applied_valuations
            .iter()
            .map(|v| v.valuation_id.as_str())
            .collect();
        format!(
            "solvency_balance_sheet unit={} entity={:?} as_of={} haircut_bps={} book_asset_basis={} valued_asset_basis={} adjusted_assets={} book_liabilities={} valued_liabilities={} deficit={} surplus={} valuations={:?} certificate_digest={hex}",
            self.unit_id,
            self.entity.map(|v| v.0),
            self.as_of,
            self.haircut_bps,
            self.book_asset_basis,
            self.valued_asset_basis,
            self.adjusted_assets,
            self.book_liabilities,
            self.valued_liabilities,
            self.deficit,
            self.surplus,
            ids,
        )
    }
}

/// Complete result of evaluating balance-sheet solvency over a snapshot and
/// authenticated valuation schedule (`fa-8j3g`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalanceSheetSolvencyReport {
    pub as_of: DateDay,
    pub haircut_bps: i64,
    pub schedule_digest: [u8; 32],
    pub units: BTreeMap<(u32, Option<VId>), UnitBalanceSheetSolvency>,
    pub findings: Vec<Finding>,
}

/// Extract an `AuthenticatedValuationSchedule` from inline
/// `fa:solvency-valuation:v1` entry extensions when present on the snapshot.
pub fn valuation_schedule_from_inline_extensions(
    procedure: &str,
    snapshot: &Snapshot,
) -> Result<Option<AuthenticatedValuationSchedule>, LanternError> {
    let mut any_inline = false;
    let mut valuations = Vec::new();
    let as_of = as_of_day(snapshot)?;
    // Only valuations posted on or before `as_of`, netted within that window:
    // one dated later did not exist on the day the balance sheet is judged.
    let mut all_live = snapshot.live_postings_through(snapshot.coordinate.effective_through)?;
    all_live.sort_by_key(|e| (e.recorded_at, e.vid));
    let mut caller_principal = VId(1);

    for e in &all_live {
        for (tag, bytes) in &e.entry.proposal.extensions {
            if *tag != VALUATION_ADJUSTMENT_EXT_TAG {
                continue;
            }
            any_inline = true;
            caller_principal = e.entry.proposal.principal_ref;
            let decoded = InlineValuationTerms::decode_list(bytes)?;
            let evidence_refs = e.entry.proposal.evidence.clone();
            for item in decoded {
                if item.valuation_id.trim().is_empty() {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "valuation_id".into(),
                        message: "inline valuation_id must be non-empty".into(),
                    });
                }
                valuations.push(DeclaredValuationInput {
                    valuation_id: item.valuation_id,
                    subject: item.subject,
                    entity: item.entity,
                    unit: item.unit,
                    basis_law: item.basis_law,
                    applicability: item.applicability,
                    signed_amount: item.signed_amount,
                    recorded_at: e.recorded_at,
                    authority: e.entry.proposal.principal_ref,
                    supersedes: item.supersedes,
                    evidence_refs: evidence_refs.clone(),
                });
            }
        }
    }

    if !any_inline {
        return Ok(None);
    }

    Ok(Some(AuthenticatedValuationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: snapshot.coordinate.book_id,
        known_at: snapshot.coordinate.known_at,
        as_of,
        caller_principal,
        unit_filter: None,
        entity_filter: None,
        valuations,
    }))
}

/// Evaluate balance-sheet solvency over signed book bases and explicit dated,
/// authenticated valuation adjustments (`fa-8j3g`).
///
/// Ordinary `RegisterEquals` attestations in `snapshot.attestations` are
/// reconciliation records and are never consulted or substituted for balances.
pub fn evaluate_balance_sheet_solvency(
    procedure: &str,
    snapshot: &Snapshot,
    book: &BookContext,
    haircut_bps: i128,
    schedule: &AuthenticatedValuationSchedule,
    work: &mut Meter<'_>,
) -> Result<BalanceSheetSolvencyReport, LanternError> {
    if !(0..=10_000).contains(&haircut_bps) {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "fair_value_haircut_bps".into(),
            message: "must be in 0..=10000".into(),
        });
    }
    let haircut_bps_i64 = i64::try_from(haircut_bps).map_err(|_| LanternError::Parameter {
        procedure: procedure.into(),
        name: "fair_value_haircut_bps".into(),
        message: "must fit in i64".into(),
    })?;
    if schedule.schema_version != SCHEDULE_SCHEMA_VERSION {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "schema_version".into(),
            message: format!(
                "unsupported valuation schedule schema_version {} (expected {})",
                schedule.schema_version, SCHEDULE_SCHEMA_VERSION
            ),
        });
    }
    if schedule.caller_principal == VId(0) {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "caller_principal".into(),
            message: "caller scope must be authenticated before reading protected solvency inputs"
                .into(),
        });
    }
    if schedule.book_id != snapshot.coordinate.book_id {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "book_id".into(),
            message: "valuation schedule book_id does not match snapshot book_id".into(),
        });
    }
    if schedule.known_at != snapshot.coordinate.known_at {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "known_at".into(),
            message: format!(
                "valuation schedule known_at {} does not match snapshot known_at {}",
                schedule.known_at.0, snapshot.coordinate.known_at.0
            ),
        });
    }

    let as_of = as_of_day(snapshot)?;
    if schedule.as_of != as_of {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "as_of".into(),
            message: format!(
                "valuation schedule as_of {} does not match snapshot effective date {}",
                schedule.as_of, as_of
            ),
        });
    }

    // 1. Authenticate and validate all declared valuation inputs before folding
    // protected account state.
    let mut by_id: BTreeMap<&str, (usize, VId, Vec<Oid>)> = BTreeMap::new();
    for (idx, v) in schedule.valuations.iter().enumerate() {
        work.compare(1)?;
        if v.valuation_id.trim().is_empty() {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "valuation_id".into(),
                message: "valuation_id must be non-empty".into(),
            });
        }
        if v.authority == VId(0) {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "authority".into(),
                message: format!(
                    "valuation `{}` is missing authorizing principal",
                    v.valuation_id
                ),
            });
        }
        if v.recorded_at > snapshot.coordinate.known_at {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "recorded_at".into(),
                message: format!(
                    "late-recorded valuation input `{}` recorded_at {} exceeds snapshot known_at {}",
                    v.valuation_id, v.recorded_at.0, snapshot.coordinate.known_at.0
                ),
            });
        }
        if let Some(filter_u) = schedule.unit_filter
            && v.unit != filter_u
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "unit".into(),
                message: format!(
                    "valuation `{}` unit {} is outside unit_filter {}",
                    v.valuation_id, v.unit.0, filter_u.0
                ),
            });
        }
        if let Some(filter_e) = schedule.entity_filter
            && v.entity != Some(filter_e)
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "entity".into(),
                message: format!(
                    "valuation `{}` entity {:?} is outside caller entity_filter {:?}",
                    v.valuation_id, v.entity, filter_e
                ),
            });
        }

        let carrying_account = match v.subject {
            ValuationSubject::Account(acct_vid) => acct_vid,
            ValuationSubject::Instrument {
                instrument,
                carrying_account,
            } => {
                let Some(inst) = snapshot.rea.instruments.get(&instrument) else {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "subject".into(),
                        message: format!(
                            "wrong-subject valuation `{}`: unknown instrument {:032x}",
                            v.valuation_id, instrument.0
                        ),
                    });
                };
                if inst.mirrors_account != carrying_account {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "subject".into(),
                        message: format!(
                            "wrong-subject valuation `{}`: instrument `{}` mirrors account {:032x}, not {:032x}",
                            v.valuation_id, inst.code, inst.mirrors_account.0, carrying_account.0
                        ),
                    });
                }
                if inst.unit != v.unit {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "unit".into(),
                        message: format!(
                            "wrong-unit valuation `{}`: unit {} mismatches instrument `{}` unit {}",
                            v.valuation_id, v.unit.0, inst.code, inst.unit.0
                        ),
                    });
                }
                carrying_account
            }
        };

        let Some(acct) = snapshot.accounts.get(&carrying_account) else {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "subject".into(),
                message: format!(
                    "wrong-subject valuation `{}`: account {:032x} does not exist in snapshot",
                    v.valuation_id, carrying_account.0
                ),
            });
        };
        let at = AccountType(acct.account_type);
        if !acct.is_leaf || !matches!(at, AccountType::ASSET | AccountType::LIABILITY) {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "subject".into(),
                message: format!(
                    "wrong-subject valuation `{}`: account `{}` must be a leaf Asset or Liability account",
                    v.valuation_id, acct.code
                ),
            });
        }
        if let UnitPolicy::Single(expected_unit) = acct.unit_policy
            && expected_unit != v.unit
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "unit".into(),
                message: format!(
                    "wrong-unit valuation `{}`: unit {} mismatches account `{}` unit {}",
                    v.valuation_id, v.unit.0, acct.code, expected_unit.0
                ),
            });
        }

        let doc_oids =
            validate_evidence_refs(procedure, snapshot, "valuation input", &v.evidence_refs)?;
        if by_id
            .insert(v.valuation_id.as_str(), (idx, carrying_account, doc_oids))
            .is_some()
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "valuation_id".into(),
                message: format!("duplicate valuation_id `{}`", v.valuation_id),
            });
        }
    }

    // 2. Validate supersession chains and deterministic conflict precedence.
    let mut superseded_by: BTreeMap<&str, &str> = BTreeMap::new();
    for v in &schedule.valuations {
        if let Some(prior_id) = &v.supersedes {
            if prior_id == &v.valuation_id {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "supersedes".into(),
                    message: format!("valuation `{}` cannot supersede itself", v.valuation_id),
                });
            }
            let Some(&(prior_idx, prior_acct, _)) = by_id.get(prior_id.as_str()) else {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "supersedes".into(),
                    message: format!(
                        "valuation `{}` supersedes unknown valuation_id `{prior_id}`",
                        v.valuation_id
                    ),
                });
            };
            let prior_v = &schedule.valuations[prior_idx];
            let curr_acct = v.subject.carrying_account();
            if prior_acct != curr_acct || prior_v.unit != v.unit || prior_v.entity != v.entity {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "supersedes".into(),
                    message: format!(
                        "valuation `{}` cannot supersede `{prior_id}` across different carrying account, unit, or entity",
                        v.valuation_id
                    ),
                });
            }
            if prior_v.recorded_at > v.recorded_at {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "supersedes".into(),
                    message: format!(
                        "valuation `{}` (recorded_at {}) cannot supersede later-recorded `{prior_id}` (recorded_at {})",
                        v.valuation_id, v.recorded_at.0, prior_v.recorded_at.0
                    ),
                });
            }
            if superseded_by
                .insert(prior_id.as_str(), v.valuation_id.as_str())
                .is_some()
            {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "conflict".into(),
                    message: format!(
                        "conflicting valuations supersede the same prior valuation `{prior_id}`"
                    ),
                });
            }
        }
    }

    // Check for supersession cycles and collect active (unsuperseded) valuations.
    type ActiveValuationEntry = (usize, Vec<String>, Vec<Oid>);
    let mut active_by_target: BTreeMap<(VId, u32, Option<VId>), ActiveValuationEntry> =
        BTreeMap::new();
    for (idx, v) in schedule.valuations.iter().enumerate() {
        // Walk forward in `superseded_by` to detect any cycle.
        let mut cursor = v.valuation_id.as_str();
        let mut hops = 0usize;
        while let Some(&next) = superseded_by.get(cursor) {
            hops = hops.saturating_add(1);
            if hops > schedule.valuations.len() {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "supersedes".into(),
                    message: "cycle detected in valuation supersession chain".into(),
                });
            }
            cursor = next;
        }
        if superseded_by.contains_key(v.valuation_id.as_str()) {
            continue;
        }

        // Active valuation must be applicable at `as_of` under its declared law;
        // stale or future-effective valuations are never silently re-dated or applied.
        match v.applicability {
            ValuationApplicabilityLaw::ExactAsOf { effective_date } => {
                if effective_date > as_of {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "applicability".into(),
                        message: format!(
                            "future-effective valuation input `{}` (effective {effective_date} > as_of {as_of})",
                            v.valuation_id
                        ),
                    });
                }
                if effective_date < as_of {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "applicability".into(),
                        message: format!(
                            "stale ExactAsOf valuation input `{}` (effective {effective_date} < as_of {as_of}); no blanket re-dating",
                            v.valuation_id
                        ),
                    });
                }
            }
            ValuationApplicabilityLaw::EffectiveWindow {
                effective_from,
                effective_through,
            } => {
                if effective_from > effective_through {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "applicability".into(),
                        message: format!(
                            "valuation `{}` has invalid window {effective_from}..={effective_through}",
                            v.valuation_id
                        ),
                    });
                }
                if effective_from > as_of {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "applicability".into(),
                        message: format!(
                            "future-effective valuation input `{}` (effective_from {effective_from} > as_of {as_of})",
                            v.valuation_id
                        ),
                    });
                }
                if effective_through < as_of {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "applicability".into(),
                        message: format!(
                            "stale EffectiveWindow valuation input `{}` (effective_through {effective_through} < as_of {as_of})",
                            v.valuation_id
                        ),
                    });
                }
            }
        }

        let (_, carrying_account, ref docs) = by_id[v.valuation_id.as_str()];
        let target_key = (carrying_account, v.unit.0, v.entity);
        if let Some((prev_idx, _, _)) = active_by_target.get(&target_key) {
            let prev_v = &schedule.valuations[*prev_idx];
            let msg = if prev_v.subject.tag() != v.subject.tag() {
                format!(
                    "conflicting valuation inputs `{}` and `{}`: double application to both account and instrument on carrying account {:032x}",
                    prev_v.valuation_id, v.valuation_id, carrying_account.0
                )
            } else {
                format!(
                    "conflicting unsuperseded valuation inputs `{}` and `{}` for carrying account {:032x}",
                    prev_v.valuation_id, v.valuation_id, carrying_account.0
                )
            };
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "conflict".into(),
                message: msg,
            });
        }

        // Collect the chain of superseded IDs and all their authenticating documents.
        let mut chain_ids = Vec::new();
        let mut chain_docs: BTreeSet<Oid> = docs.iter().copied().collect();
        let mut walk = v.supersedes.as_deref();
        while let Some(pid) = walk {
            chain_ids.push(pid.to_string());
            let (pidx, _, ref pdocs) = by_id[pid];
            chain_docs.extend(pdocs.iter().copied());
            walk = schedule.valuations[pidx].supersedes.as_deref();
        }
        active_by_target.insert(
            target_key,
            (idx, chain_ids, chain_docs.into_iter().collect()),
        );
    }

    // 3. Fold posted book balances through `as_of` (ignoring any `RegisterEquals`
    // reconciliation assertions in `snapshot.attestations`).
    let mut live_through = snapshot.live_postings_through(snapshot.coordinate.effective_through)?;
    live_through.sort_by_key(|e| e.vid);
    let scope =
        crate::projection::entity_scope(live_through.iter().flat_map(|e| &e.entry.proposal.legs))?;

    let mut acct_net: BTreeMap<(VId, u32, Option<VId>), i128> = BTreeMap::new();
    let mut scope_entries: BTreeMap<(u32, Option<VId>), (BTreeSet<VId>, u64)> = BTreeMap::new();

    for e in &live_through {
        work.entry()?;
        let has_inline_val = e
            .entry
            .proposal
            .extensions
            .iter()
            .any(|(t, _)| *t == VALUATION_ADJUSTMENT_EXT_TAG);
        for leg in &e.entry.proposal.legs {
            work.leg()?;
            let entity = crate::projection::scoped_entity(&scope, leg)?;
            if let Some(filter_u) = schedule.unit_filter
                && leg.amount.unit != filter_u
            {
                continue;
            }
            if let Some(filter_e) = schedule.entity_filter
                && entity != Some(filter_e)
            {
                continue;
            }
            let Some(acct) = snapshot.accounts.get(&leg.account_ref) else {
                continue;
            };
            let at = AccountType(acct.account_type);
            if !matches!(at, AccountType::ASSET | AccountType::LIABILITY) {
                if has_inline_val {
                    scope_entries
                        .entry((leg.amount.unit.0, entity))
                        .or_default()
                        .0
                        .insert(e.vid);
                }
                continue;
            }
            let signed = signed_leg(leg.side, leg.amount.mantissa)?;
            let cell = acct_net
                .entry((leg.account_ref, leg.amount.unit.0, entity))
                .or_default();
            *cell = cell
                .checked_add(signed)
                .ok_or(LanternError::Overflow("solvency balance sheet fold"))?;
            let inputs = scope_entries
                .entry((leg.amount.unit.0, entity))
                .or_default();
            inputs.0.insert(e.vid);
            inputs.1 = inputs.1.saturating_add(1);
        }
    }

    // Ensure every target of an active valuation is represented even if its
    // posted book balance is zero.
    for &target_key in active_by_target.keys() {
        acct_net.entry(target_key).or_default();
    }

    #[derive(Default)]
    struct UnitBalanceAccum {
        book_asset_basis: i128,
        valued_asset_basis: i128,
        book_liabilities: i128,
        valued_liabilities: i128,
        accts: BTreeSet<VId>,
        applied_valuations: Vec<AppliedValuationRecord>,
        docs: BTreeSet<Oid>,
    }

    let mut by_scope: BTreeMap<(u32, Option<VId>), UnitBalanceAccum> = BTreeMap::new();
    for ((acct_vid, unit_id, entity), posted_net) in acct_net {
        work.compare(1)?;
        let Some(acct) = snapshot.accounts.get(&acct_vid) else {
            continue;
        };
        let at = AccountType(acct.account_type);
        let row = by_scope.entry((unit_id, entity)).or_default();
        row.accts.insert(acct_vid);

        let book_signed_basis = match at {
            AccountType::ASSET => posted_net,
            AccountType::LIABILITY => amount_negated(posted_net, "solvency liability book basis")?,
            _ => continue,
        };

        let valued_signed_basis = if let Some((val_idx, superseded_ids, ev_docs)) =
            active_by_target.remove(&(acct_vid, unit_id, entity))
        {
            let v = &schedule.valuations[val_idx];
            let valued = match v.basis_law {
                ValuationBasisLaw::SignedDelta => amount_sum(
                    book_signed_basis,
                    v.signed_amount,
                    "solvency valuation delta",
                )?,
                ValuationBasisLaw::AbsoluteSignedBasis => v.signed_amount,
            };
            let effective_delta =
                amount_difference(valued, book_signed_basis, "solvency valuation delta")?;
            row.docs.extend(ev_docs.iter().copied());
            row.applied_valuations.push(AppliedValuationRecord {
                valuation_id: v.valuation_id.clone(),
                subject: v.subject,
                carrying_account: acct_vid,
                unit_id,
                entity,
                basis_law: v.basis_law,
                applicability: v.applicability,
                book_signed_basis,
                valued_signed_basis: valued,
                effective_delta,
                recorded_at: v.recorded_at,
                authority: v.authority,
                superseded_ids,
                evidence_documents: ev_docs,
            });
            valued
        } else {
            book_signed_basis
        };

        match at {
            AccountType::ASSET => {
                row.book_asset_basis = amount_sum(
                    row.book_asset_basis,
                    book_signed_basis,
                    "solvency signed assets sum",
                )?;
                row.valued_asset_basis = amount_sum(
                    row.valued_asset_basis,
                    valued_signed_basis,
                    "solvency valued assets sum",
                )?;
            }
            AccountType::LIABILITY => {
                row.book_liabilities = amount_sum(
                    row.book_liabilities,
                    book_signed_basis,
                    "solvency liabilities sum",
                )?;
                row.valued_liabilities = amount_sum(
                    row.valued_liabilities,
                    valued_signed_basis,
                    "solvency valued liabilities sum",
                )?;
            }
            _ => {}
        }
    }

    let schedule_digest = schedule.schedule_digest()?;
    let mut units = BTreeMap::new();
    let mut findings = Vec::new();

    for ((unit_id, entity), mut row) in by_scope {
        row.applied_valuations
            .sort_by(|a, b| a.valuation_id.cmp(&b.valuation_id));
        let adjusted_assets = if row.valued_asset_basis > 0 {
            let kept_bps = amount_difference(10_000, haircut_bps, "solvency asset haircut")?;
            amount_scaled_bps(row.valued_asset_basis, kept_bps, "solvency asset haircut")?
        } else {
            row.valued_asset_basis
        };
        let (deficit, surplus) = if row.valued_liabilities > adjusted_assets {
            (
                amount_difference(row.valued_liabilities, adjusted_assets, "solvency deficit")?,
                0,
            )
        } else {
            (
                0,
                amount_difference(adjusted_assets, row.valued_liabilities, "solvency surplus")?,
            )
        };

        let closure_documents: Vec<Oid> = row.docs.into_iter().collect();
        let certificate_digest = {
            let mut w = Writer::new();
            w.fixed(&schedule_digest)
                .fixed(&snapshot.inputs_digest)
                .u32(unit_id)
                .opt(entity.as_ref(), |w, e| {
                    w.u128(e.0);
                })
                .i32(as_of.0)
                .i64(haircut_bps_i64)
                .i128(row.book_asset_basis)
                .i128(row.valued_asset_basis)
                .i128(adjusted_assets)
                .i128(row.book_liabilities)
                .i128(row.valued_liabilities)
                .i128(deficit)
                .i128(surplus)
                .list(&row.applied_valuations, |w, av| {
                    w.str(&av.valuation_id)
                        .u8(av.subject.tag())
                        .u128(av.carrying_account.0)
                        .u8(av.basis_law.tag())
                        .u8(av.applicability.tag());
                    match av.applicability {
                        ValuationApplicabilityLaw::ExactAsOf { effective_date } => {
                            w.i32(effective_date.0);
                        }
                        ValuationApplicabilityLaw::EffectiveWindow {
                            effective_from,
                            effective_through,
                        } => {
                            w.i32(effective_from.0).i32(effective_through.0);
                        }
                    }
                    w.i128(av.book_signed_basis)
                        .i128(av.valued_signed_basis)
                        .i128(av.effective_delta)
                        .u64(av.recorded_at.0)
                        .u128(av.authority.0)
                        .list(&av.superseded_ids, |w, s| {
                            w.str(s);
                        })
                        .list(&av.evidence_documents, |w, d| {
                            w.fixed(&d.0);
                        });
                });
            let bytes = w.finish()?;
            let mut h = Hasher::new();
            h.update(BALANCE_SHEET_CLOSURE_DOMAIN);
            h.update(&bytes);
            h.finalize().0
        };

        if deficit > 0 {
            let mut cites: Vec<Cite> = row.accts.into_iter().map(Cite::Account).collect();
            let mut population = u64::try_from(row.applied_valuations.len()).unwrap_or(1);
            if let Some((entries, count)) = scope_entries.get(&(unit_id, entity)) {
                population = population.saturating_add(*count);
                let needed = cites
                    .len()
                    .saturating_add(entries.len())
                    .saturating_add(closure_documents.len());
                if needed > MAX_CITES {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "scope".into(),
                        message: format!(
                            "the complete signed solvency basis exceeds {MAX_CITES} citations; narrow the recorded/effective scope; no contributing account, entry, or valuation document is omitted"
                        ),
                    });
                }
                cites.extend(entries.iter().copied().map(Cite::Entry));
            } else if cites.len().saturating_add(closure_documents.len()) > MAX_CITES {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "scope".into(),
                    message: format!(
                        "the complete signed solvency basis exceeds {MAX_CITES} citations; narrow the recorded/effective scope; no contributing account, entry, or valuation document is omitted"
                    ),
                });
            }
            cites.extend(closure_documents.iter().copied().map(Cite::Document));

            let prefix = format!(
                "unit {unit_id} signed balance-sheet deficit: book_asset_basis={}, asset_basis={}, adjusted_assets={adjusted_assets}, book_liabilities={}, total_liabilities={}, insolvency_deficit={deficit} (haircut_bps={haircut_bps}; valuations=[",
                row.book_asset_basis,
                row.valued_asset_basis,
                row.book_liabilities,
                row.valued_liabilities,
            );
            let suffix = "]; technical solvency predicate)";
            let budget = crate::MAX_NARRATIVE_BYTES.saturating_sub(prefix.len() + suffix.len());
            let val_summary = if row.applied_valuations.is_empty() {
                "none".to_string()
            } else {
                let items: Vec<String> = row
                    .applied_valuations
                    .iter()
                    .map(|av| {
                        format!(
                            "{}:{}:{}",
                            av.valuation_id,
                            av.basis_law.name(),
                            av.applicability.describe()
                        )
                    })
                    .collect();
                crate::bounded_list(&items, ",", budget)
            };
            let scale = crate::unit_scale(book, unit_id)?;
            findings.push(finding(
                procedure,
                Severity::Critical,
                Statistic {
                    name: "insolvency_deficit".into(),
                    value: deficit,
                    scale,
                    population: population.max(1),
                },
                cites,
                format!("{prefix}{val_summary}{suffix}"),
            ));
        }

        units.insert(
            (unit_id, entity),
            UnitBalanceSheetSolvency {
                unit_id,
                entity,
                as_of,
                haircut_bps: haircut_bps_i64,
                book_asset_basis: row.book_asset_basis,
                valued_asset_basis: row.valued_asset_basis,
                adjusted_assets,
                book_liabilities: row.book_liabilities,
                valued_liabilities: row.valued_liabilities,
                deficit,
                surplus,
                applied_valuations: row.applied_valuations,
                closure_documents,
                certificate_digest,
            },
        );
    }

    Ok(BalanceSheetSolvencyReport {
        as_of,
        haircut_bps: haircut_bps_i64,
        schedule_digest,
        units,
        findings,
    })
}

#[cfg(test)]
use crate::{Coordinate, Params, run_over};
#[cfg(test)]
use fa_journal::AccountRoleSpec;
#[cfg(test)]
use fa_journal::rows::AccountRow;
#[cfg(test)]
use fa_model::{
    ControlPayload, EntryOrigin, EntryPayload, EntryRef, Erasable, LegPayload, SealKey, Settlement,
    SymbolTable, account_vid,
};
#[cfg(test)]
use fa_money::UnitRegistry;
#[cfg(test)]
use fa_time::FiscalCalendar;

#[cfg(test)]
fn day(y: i32, m: u8, d: u8) -> DateDay {
    DateDay::from_ymd(y, m, d).unwrap()
}

#[cfg(test)]
fn test_fixture(as_of: DateDay) -> (Snapshot, BookContext, VId, VId, Oid) {
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let book_id = Id128([0x5a; 16]);
    let book = BookContext {
        book_id,
        calendar,
        units,
        seal_key: SealKey([0x44; 32]),
        symbols: SymbolTable::compiled(),
    };
    let cash_vid = account_vid(book_id, "1000");
    let ap_vid = account_vid(book_id, "2000");
    let exp_vid = account_vid(book_id, "6000");

    let mut accounts = BTreeMap::new();
    for (vid, code, name, account_type, normal_balance) in [
        (cash_vid, "1000", "Operating Cash", 1u8, 0u8),
        (ap_vid, "2000", "Accounts Payable", 2u8, 1u8),
        (exp_vid, "6000", "Operating Expense", 5u8, 0u8),
    ] {
        accounts.insert(
            vid,
            AccountRow {
                vid,
                code: code.into(),
                name: name.into(),
                account_type,
                normal_balance,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                created_at: CommitSeq(1),
                limit: None,
            },
        );
    }

    let role_payload = EntryPayload {
        schema_minor: 0,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::SCHEMA_CONTROL,
        effective_date: day(2026, 1, 1),
        document_date: None,
        description: Erasable::seal(
            &"assign cash role".to_string(),
            None,
            &book.seal_key,
            [1; 32],
            [1; 24],
        ),
        effective_period: None,
        unit_totals: Vec::new(),
        legs: Vec::new(),
        control: Some(ControlPayload::SchemaChange {
            kind: fa_journal::account_role::SCHEMA_CHANGE_ACCOUNT_ROLE,
            canonical_bytes: AccountRoleSpec {
                account: cash_vid,
                role: "cash".into(),
                assigned: true,
            }
            .encode()
            .unwrap(),
        }),
        base_totals: None,
        idempotency_key: b"role-cash".to_vec(),
        origin: EntryOrigin::Control {
            control_kind: fa_model::ControlKind::CHART_INSTALL,
            spec_body_digest: [1; 32],
        },
        principal_ref: VId(7),
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let role_entry = SnapshotEntry {
        vid: VId(1),
        entry: role_payload.seal(Vec::new(), None).unwrap(),
        recorded_at: CommitSeq(1),
        period: String::new(),
        approvals: Vec::new(),
    };

    let doc_oid = fa_journal::evidence::document_oid(book_id, &[0xaa; 32]);
    let mut documents = BTreeMap::new();
    documents.insert(
        doc_oid,
        crate::snapshot::SnapshotDocument {
            kind: 1,
            grade: 1,
            uploader: VId(7),
        },
    );

    let mut snapshot = Snapshot {
        coordinate: Coordinate {
            book_id,
            known_at: CommitSeq(50),
            effective_through: Some(as_of),
        },
        entries: vec![role_entry],
        accounts,
        roles: fa_journal::AccountRoles::default(),
        periods: BTreeMap::new(),
        transitions: BTreeMap::new(),
        open_items_as_of: None,
        rea: fa_journal::rea::ReaSnapshot {
            known_at: CommitSeq(50),
            parties: BTreeMap::new(),
            instruments: BTreeMap::new(),
            legal_entities: BTreeMap::new(),
            external_ids: BTreeMap::new(),
            relationships: Vec::new(),
            events: BTreeMap::new(),
            deposit_profiles: Vec::new(),
        },
        declared_entities: BTreeMap::new(),
        attestations: BTreeMap::new(),
        documents,
        supplements: BTreeMap::new(),
        bank_reconciliations: None,
        bank_transfers: None,
        inputs_digest: [0x22; 32],
    };
    snapshot.fold_roles().unwrap();
    (snapshot, book, cash_vid, ap_vid, doc_oid)
}

#[cfg(test)]
fn make_posting(
    book: &BookContext,
    vid: VId,
    eff: DateDay,
    class: EntryClass,
    legs: Vec<LegPayload>,
    extensions: Vec<(u16, Vec<u8>)>,
    doc_oid: Oid,
) -> SnapshotEntry {
    make_superseding_posting(book, vid, eff, class, legs, extensions, doc_oid, Vec::new())
}

/// A Reversal of `target` effective `eff`: its legs on opposite sides.
#[cfg(test)]
fn make_reversal(
    book: &BookContext,
    vid: VId,
    eff: DateDay,
    target: &SnapshotEntry,
    doc_oid: Oid,
) -> SnapshotEntry {
    let legs = target
        .entry
        .proposal
        .legs
        .iter()
        .map(|leg| {
            let side = match leg.side {
                Side::Debit => Side::Credit,
                Side::Credit => Side::Debit,
            };
            LegPayload::simple(side, leg.account_ref, leg.amount)
        })
        .collect();
    make_superseding_posting(
        book,
        vid,
        eff,
        EntryClass::REVERSAL,
        legs,
        Vec::new(),
        doc_oid,
        vec![fa_model::Supersession {
            target: EntryRef {
                vid: target.vid,
                entry_digest: target.entry.entry_digest,
            },
            kind: fa_model::SupersessionKind::Reverses,
            reason_code: 1,
        }],
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn make_superseding_posting(
    book: &BookContext,
    vid: VId,
    eff: DateDay,
    class: EntryClass,
    legs: Vec<LegPayload>,
    extensions: Vec<(u16, Vec<u8>)>,
    doc_oid: Oid,
    supersession: Vec<fa_model::Supersession>,
) -> SnapshotEntry {
    let seq = u64::try_from(vid.0).unwrap();
    let payload = EntryPayload {
        schema_minor: if extensions.is_empty() {
            0
        } else {
            fa_model::entry::EXTENSIONS_MINOR
        },
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class,
        effective_date: eff,
        document_date: Some(eff),
        description: Erasable::seal(
            &"posting".to_string(),
            None,
            &book.seal_key,
            [2; 32],
            [2; 24],
        ),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: seq.to_le_bytes().to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([2; 32]),
            intent_kind: 1,
        },
        principal_ref: VId(7),
        session_ref: None,
        evidence: vec![EvidenceRef {
            document_oid: doc_oid,
            doc_commit: [0xaa; 32],
            role: 1,
        }],
        supersession,
        pending: (class == EntryClass::PENDING).then_some(fa_model::Pending {
            timeout_ns: None,
            resolution_of: None,
            disposition: None,
        }),
        external_ids: Vec::new(),
        extensions,
        tags: Vec::new(),
    };
    SnapshotEntry {
        vid,
        entry: payload.seal(Vec::new(), None).unwrap(),
        recorded_at: CommitSeq(seq),
        period: "2026-01".into(),
        approvals: Vec::new(),
    }
}

#[cfg(test)]
#[test]
fn unscheduled_cash_flow_screen_uses_one_as_of_for_cash_and_liabilities() {
    let as_of = day(2026, 4, 30);
    for (payment_day, expected_cash, expected_liabilities, expected_population) in [
        (day(2026, 4, 29), 0, 200, 5),
        (as_of, 0, 200, 5),
        (day(2026, 5, 1), 200, 400, 3),
        (day(2026, 5, 30), 200, 400, 3),
        (day(2026, 6, 1), 200, 400, 3),
    ] {
        let (mut snapshot, book, cash, payable, document) = test_fixture(as_of);
        let usd = book.units.lookup("USD").unwrap();
        let expense = account_vid(book.book_id, "6000");
        snapshot.entries.push(make_posting(
            &book,
            VId(10),
            day(2026, 4, 1),
            EntryClass::ORIGINAL,
            vec![
                LegPayload::simple(Side::Debit, cash, Amount::new(usd, 200)),
                LegPayload::simple(Side::Credit, expense, Amount::new(usd, 200)),
            ],
            Vec::new(),
            document,
        ));
        for vid in [VId(20), VId(21)] {
            snapshot.entries.push(make_posting(
                &book,
                vid,
                day(2026, 4, 2),
                EntryClass::ORIGINAL,
                vec![
                    LegPayload::simple(Side::Debit, expense, Amount::new(usd, 200)),
                    LegPayload::simple(Side::Credit, payable, Amount::new(usd, 200)),
                ],
                Vec::new(),
                document,
            ));
        }
        let invoice = &snapshot.entries[2];
        let mut payment = LegPayload::simple(Side::Debit, payable, Amount::new(usd, 200));
        payment.settles.push(Settlement {
            target: EntryRef {
                vid: invoice.vid,
                entry_digest: invoice.entry.entry_digest,
            },
            ordinal: 1,
            amount: Amount::new(usd, 200),
        });
        snapshot.entries.push(make_posting(
            &book,
            VId(30),
            payment_day,
            EntryClass::ORIGINAL,
            vec![
                payment,
                LegPayload::simple(Side::Credit, cash, Amount::new(usd, 200)),
            ],
            Vec::new(),
            document,
        ));

        // Cash 200 against liabilities 400 is short by 200. Paying one debt
        // spends the same 200 of cash: it cannot eliminate that shortfall,
        // whether the payment is already effective or lies after the cutoff.
        let procedure = crate::cutoff::SolvencyCashFlowTest::new().unwrap();
        let report = run_over(&snapshot, &book, &procedure).unwrap();
        assert_eq!(report.findings.len(), 1, "payment on {payment_day}");
        let finding = &report.findings[0];
        assert_eq!(finding.statistic.value, 200);
        assert_eq!(finding.statistic.population, expected_population);
        assert!(
            finding
                .narrative
                .contains(&format!("liquid_cash={expected_cash},"))
        );
        assert!(
            finding
                .narrative
                .contains(&format!("book_liabilities={expected_liabilities},"))
        );
        assert!(
            finding
                .narrative
                .contains("no contractual maturity conclusion")
        );
        assert_eq!(
            finding.cites.contains(&Cite::Entry(VId(30))),
            payment_day <= as_of,
        );
        assert!(
            crate::witness::determinism(&snapshot, &book, &procedure)
                .unwrap()
                .deterministic()
        );
    }
}

#[cfg(test)]
#[test]
fn unscheduled_cash_flow_screen_ignores_future_liabilities_and_reversals() {
    let as_of = day(2026, 4, 30);
    let (mut snapshot, book, cash, payable, document) = test_fixture(as_of);
    let usd = book.units.lookup("USD").unwrap();
    let expense = account_vid(book.book_id, "6000");
    let funding = make_posting(
        &book,
        VId(10),
        day(2026, 4, 1),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, cash, Amount::new(usd, 100)),
            LegPayload::simple(Side::Credit, expense, Amount::new(usd, 100)),
        ],
        Vec::new(),
        document,
    );
    let liability = make_posting(
        &book,
        VId(20),
        day(2026, 4, 2),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, expense, Amount::new(usd, 200)),
            LegPayload::simple(Side::Credit, payable, Amount::new(usd, 200)),
        ],
        Vec::new(),
        document,
    );
    snapshot.entries.extend([funding, liability.clone()]);
    let procedure = crate::cutoff::SolvencyCashFlowTest::new().unwrap();
    let original = run_over(&snapshot, &book, &procedure).unwrap();
    assert_eq!(original.findings.len(), 1);
    assert_eq!(original.findings[0].statistic.value, 100);

    snapshot.entries.push(make_reversal(
        &book,
        VId(30),
        day(2026, 5, 1),
        &liability,
        document,
    ));
    let reversed_later = run_over(&snapshot, &book, &procedure).unwrap();
    assert_eq!(reversed_later.findings, original.findings);

    snapshot.entries.push(make_posting(
        &book,
        VId(40),
        day(2026, 5, 2),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, expense, Amount::new(usd, 500)),
            LegPayload::simple(Side::Credit, payable, Amount::new(usd, 500)),
        ],
        Vec::new(),
        document,
    ));
    let new_liability_later = run_over(&snapshot, &book, &procedure).unwrap();
    assert_eq!(new_liability_later.findings, original.findings);

    // Once the coordinate reaches the reversal, the original obligation is
    // gone. Reaching the new borrowing then exposes that debt in the screen.
    snapshot.coordinate.effective_through = Some(day(2026, 5, 1));
    assert!(
        run_over(&snapshot, &book, &procedure)
            .unwrap()
            .findings
            .is_empty()
    );
    snapshot.coordinate.effective_through = Some(day(2026, 5, 2));
    let current = run_over(&snapshot, &book, &procedure).unwrap();
    assert_eq!(current.findings.len(), 1);
    assert_eq!(current.findings[0].statistic.value, 400);
}

#[cfg(test)]
#[test]
fn unscheduled_cash_nets_overdrafts_like_a_single_entity_schedule() {
    let as_of = day(2026, 4, 30);
    for (other_side, other_amount, expected_cash, expected_shortfall) in [
        (Side::Credit, 90, 10, 40),
        (Side::Credit, 110, 0, 50),
        (Side::Debit, 20, 120, 0),
    ] {
        let (mut snapshot, book, cash, payable, document) = test_fixture(as_of);
        let usd = book.units.lookup("USD").unwrap();
        let expense = account_vid(book.book_id, "6000");
        let other_cash = account_vid(book.book_id, "1010");
        let mut account = snapshot.accounts[&cash].clone();
        account.vid = other_cash;
        account.code = "1010".into();
        account.name = "Second cash account".into();
        snapshot.accounts.insert(other_cash, account);
        let mut role = snapshot.entries[0].entry.proposal.clone();
        role.idempotency_key = b"role-other-cash".to_vec();
        role.control = Some(ControlPayload::SchemaChange {
            kind: fa_journal::account_role::SCHEMA_CHANGE_ACCOUNT_ROLE,
            canonical_bytes: AccountRoleSpec {
                account: other_cash,
                role: "cash".into(),
                assigned: true,
            }
            .encode()
            .unwrap(),
        });
        snapshot.entries.push(SnapshotEntry {
            vid: VId(2),
            entry: role.seal(Vec::new(), None).unwrap(),
            recorded_at: CommitSeq(2),
            period: String::new(),
            approvals: Vec::new(),
        });
        snapshot.fold_roles().unwrap();
        let opposite = match other_side {
            Side::Debit => Side::Credit,
            Side::Credit => Side::Debit,
        };
        for (vid, legs) in [
            (
                VId(10),
                vec![
                    LegPayload::simple(Side::Debit, cash, Amount::new(usd, 100)),
                    LegPayload::simple(Side::Credit, expense, Amount::new(usd, 100)),
                ],
            ),
            (
                VId(20),
                vec![
                    LegPayload::simple(other_side, other_cash, Amount::new(usd, other_amount)),
                    LegPayload::simple(opposite, expense, Amount::new(usd, other_amount)),
                ],
            ),
            (
                VId(30),
                vec![
                    LegPayload::simple(Side::Debit, expense, Amount::new(usd, 50)),
                    LegPayload::simple(Side::Credit, payable, Amount::new(usd, 50)),
                ],
            ),
        ] {
            snapshot.entries.push(make_posting(
                &book,
                vid,
                as_of,
                EntryClass::ORIGINAL,
                legs,
                Vec::new(),
                document,
            ));
        }
        let procedure = crate::cutoff::SolvencyCashFlowTest::new().unwrap();
        let screen = run_over(&snapshot, &book, &procedure).unwrap();
        assert_eq!(screen.version, 6);
        assert_eq!(screen.findings.len(), usize::from(expected_shortfall > 0));
        if expected_shortfall > 0 {
            let finding = &screen.findings[0];
            assert_eq!(finding.statistic.value, expected_shortfall);
            assert!(finding.cites.contains(&Cite::Account(other_cash)));
            assert!(finding.cites.contains(&Cite::Entry(VId(20))));
            assert!(
                finding
                    .narrative
                    .contains(&format!("liquid_cash={expected_cash},"))
            );
            assert!(
                finding
                    .narrative
                    .contains("maturity_basis=unscheduled_book_liability_screen")
            );
        }

        let schedule = AuthenticatedObligationSchedule {
            schema_version: SCHEDULE_SCHEMA_VERSION,
            book_id: book.book_id,
            known_at: snapshot.coordinate.known_at,
            as_of,
            unit_filter: None,
            entity_filter: None,
            obligations: vec![ScheduledObligation {
                entry: VId(30),
                ordinal: 1,
                account: payable,
                unit: usd,
                entity: None,
                status: ObligationStatus::Contractual,
                installments: vec![ObligationInstallment {
                    due_date: day(2026, 5, 1),
                    amount: 50,
                }],
                evidence_refs: vec![EvidenceRef {
                    document_oid: document,
                    doc_commit: [0xaa; 32],
                    role: 1,
                }],
            }],
            commitments: Vec::new(),
            expected_inflows: Vec::new(),
        };
        let mut meter = Meter::new(crate::cutoff::SolvencyCashFlowTest::ID, None, None);
        let authenticated = evaluate_cash_flow_solvency(
            crate::cutoff::SolvencyCashFlowTest::ID,
            &snapshot,
            &book,
            30,
            &schedule,
            &mut meter,
        )
        .unwrap();
        let unit = &authenticated.units[&(usd.0, None)];
        assert_eq!(unit.liquid_cash, expected_cash);
        assert_eq!(unit.shortfall, expected_shortfall);
        assert!(
            crate::witness::determinism(&snapshot, &book, &procedure)
                .unwrap()
                .deterministic()
        );
    }
}

#[cfg(test)]
#[test]
fn unscheduled_cash_preserves_entity_deficits_and_contributing_citations() {
    let as_of = day(2026, 4, 30);
    let entity_a = VId(70);
    let entity_b = VId(71);
    for other_is_cash in [true, false] {
        let (mut snapshot, book, cash, payable, document) = test_fixture(as_of);
        let usd = book.units.lookup("USD").unwrap();
        let expense = account_vid(book.book_id, "6000");
        for (vid, entity, debit, credit, amount) in [
            (VId(10), entity_a, cash, expense, 100),
            (VId(20), entity_a, expense, payable, 400),
            (
                VId(30),
                entity_b,
                if other_is_cash { cash } else { payable },
                expense,
                500,
            ),
        ] {
            let mut legs = vec![
                LegPayload::simple(Side::Debit, debit, Amount::new(usd, amount)),
                LegPayload::simple(Side::Credit, credit, Amount::new(usd, amount)),
            ];
            for leg in &mut legs {
                leg.dimension_set
                    .push((fa_model::LEGAL_ENTITY_DIMENSION, entity));
            }
            snapshot.entries.push(make_posting(
                &book,
                vid,
                as_of,
                EntryClass::ORIGINAL,
                legs,
                Vec::new(),
                document,
            ));
        }
        let procedure = crate::cutoff::SolvencyCashFlowTest::new().unwrap();
        let current = run_over(&snapshot, &book, &procedure).unwrap();
        assert_eq!(current.version, 6);
        assert_eq!(current.findings.len(), 1);
        let finding = &current.findings[0];
        assert_eq!(finding.statistic.value, 300);
        assert_eq!(finding.statistic.population, 2);
        assert!(
            finding
                .narrative
                .contains(&format!("legal_entity={:032x}", entity_a.0))
        );
        assert!(
            finding
                .narrative
                .contains("liquid_cash=100, book_liabilities=400")
        );
        assert!(finding.cites.contains(&Cite::Entry(VId(10))));
        assert!(finding.cites.contains(&Cite::Entry(VId(20))));
        assert!(!finding.cites.contains(&Cite::Entry(VId(30))));
        assert!(finding.cites.contains(&Cite::Account(cash)));
        assert!(finding.cites.contains(&Cite::Account(payable)));

        // The published v5 whole-book screen remains executable verbatim.
        // Both B's cash and B's debit balance on the shared payable account
        // could cover A under that deliberately broader interpretation.
        let legacy = crate::cutoff::SolvencyCashFlowTest::with_legacy_scope(
            Params::defaults(crate::cutoff::SolvencyCashFlowTest::ID).unwrap(),
        );
        let old = run_over(&snapshot, &book, &legacy).unwrap();
        assert_eq!(old.version, 5);
        assert!(old.findings.is_empty());

        let schedule = AuthenticatedObligationSchedule {
            schema_version: SCHEDULE_SCHEMA_VERSION,
            book_id: book.book_id,
            known_at: snapshot.coordinate.known_at,
            as_of,
            unit_filter: None,
            entity_filter: None,
            obligations: vec![ScheduledObligation {
                entry: VId(20),
                ordinal: 1,
                account: payable,
                unit: usd,
                entity: Some(entity_a),
                status: ObligationStatus::Contractual,
                installments: vec![ObligationInstallment {
                    due_date: day(2026, 5, 1),
                    amount: 400,
                }],
                evidence_refs: vec![EvidenceRef {
                    document_oid: document,
                    doc_commit: [0xaa; 32],
                    role: 1,
                }],
            }],
            commitments: Vec::new(),
            expected_inflows: Vec::new(),
        };
        let mut meter = Meter::new(crate::cutoff::SolvencyCashFlowTest::ID, None, None);
        let scheduled = evaluate_cash_flow_solvency(
            crate::cutoff::SolvencyCashFlowTest::ID,
            &snapshot,
            &book,
            30,
            &schedule,
            &mut meter,
        )
        .unwrap();
        let unit = &scheduled.units[&(usd.0, Some(entity_a))];
        assert_eq!(unit.liquid_cash, 100);
        assert_eq!(unit.shortfall, finding.statistic.value);
        assert!(
            crate::witness::determinism(&snapshot, &book, &procedure)
                .unwrap()
                .deterministic()
        );
    }
}

#[cfg(test)]
#[test]
fn unscheduled_cash_normalizes_only_unambiguous_entity_scopes() {
    let as_of = day(2026, 4, 30);
    let (mut snapshot, book, cash, payable, document) = test_fixture(as_of);
    let usd = book.units.lookup("USD").unwrap();
    let expense = account_vid(book.book_id, "6000");
    for (vid, debit, credit, amount) in [
        (VId(10), cash, expense, 100),
        (VId(20), expense, payable, 400),
    ] {
        snapshot.entries.push(make_posting(
            &book,
            vid,
            as_of,
            EntryClass::ORIGINAL,
            vec![
                LegPayload::simple(Side::Debit, debit, Amount::new(usd, amount)),
                LegPayload::simple(Side::Credit, credit, Amount::new(usd, amount)),
            ],
            Vec::new(),
            document,
        ));
    }
    let procedure = crate::cutoff::SolvencyCashFlowTest::new().unwrap();
    let unassigned = run_over(&snapshot, &book, &procedure).unwrap();
    assert_eq!(unassigned.findings[0].statistic.value, 300);
    assert!(
        unassigned.findings[0]
            .narrative
            .contains("legal_entity=unassigned")
    );
    let tag = |entry: &mut SnapshotEntry, entity| {
        let mut proposal = entry.entry.proposal.clone();
        for leg in &mut proposal.legs {
            leg.dimension_set
                .push((fa_model::LEGAL_ENTITY_DIMENSION, entity));
        }
        entry.entry = proposal.seal(Vec::new(), None).unwrap();
    };
    let entity_a = VId(70);
    let entity_b = VId(71);
    tag(&mut snapshot.entries[1], entity_a);
    let sole = run_over(&snapshot, &book, &procedure).unwrap();
    assert_eq!(sole.findings[0].statistic, unassigned.findings[0].statistic);
    assert_eq!(sole.findings[0].cites, unassigned.findings[0].cites);
    assert!(
        sole.findings[0]
            .narrative
            .contains(&format!("legal_entity={:032x}", entity_a.0))
    );

    tag(&mut snapshot.entries[2], entity_b);
    let separate = run_over(&snapshot, &book, &procedure).unwrap();
    assert_eq!(separate.findings[0].statistic.value, 400);
    assert!(!separate.findings[0].cites.contains(&Cite::Entry(VId(10))));
    snapshot.entries.push(make_posting(
        &book,
        VId(30),
        as_of,
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, cash, Amount::new(usd, 1)),
            LegPayload::simple(Side::Credit, expense, Amount::new(usd, 1)),
        ],
        Vec::new(),
        document,
    ));
    assert!(matches!(
        run_over(&snapshot, &book, &procedure),
        Err(LanternError::Overflow("missing money-flow legal entity"))
    ));
}

#[cfg(test)]
#[test]
fn receivable_maturity_never_becomes_a_debt_or_an_assumed_cash_receipt() {
    let as_of = day(2026, 4, 30);
    let (mut snapshot, book, cash_vid, ap_vid, doc_oid) = test_fixture(as_of);
    let ar_vid = account_vid(book.book_id, "1100");
    let usd = book.units.lookup("USD").unwrap();
    snapshot.accounts.insert(
        ar_vid,
        AccountRow {
            vid: ar_vid,
            code: "1100".into(),
            name: "Accounts Receivable".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            created_at: CommitSeq(1),
            limit: None,
        },
    );
    // A balanced mixed book has 100 cash, 600 receivable and 700 payable.
    // Both contractual schedules mature inside the same 30-day horizon.
    let legs = vec![
        LegPayload::simple(Side::Debit, cash_vid, Amount::new(usd, 100)),
        LegPayload::simple(Side::Debit, ar_vid, Amount::new(usd, 600)),
        LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 700)),
    ];
    let terms = vec![
        InlineObligationTerms {
            ordinal: 1,
            status: ObligationStatus::Contractual,
            installments: vec![ObligationInstallment {
                due_date: day(2026, 5, 20),
                amount: 600,
            }],
        },
        InlineObligationTerms {
            ordinal: 2,
            status: ObligationStatus::Contractual,
            installments: vec![ObligationInstallment {
                due_date: day(2026, 5, 20),
                amount: 700,
            }],
        },
    ];
    snapshot.entries.push(make_posting(
        &book,
        VId(10),
        day(2026, 4, 1),
        EntryClass::ORIGINAL,
        legs.clone(),
        vec![InlineObligationTerms::to_extension_for_legs(&terms, &legs).unwrap()],
        doc_oid,
    ));
    let procedure = crate::cutoff::SolvencyCashFlowTest::ID;
    let schedule = schedule_from_inline_extensions(procedure, &snapshot, as_of)
        .unwrap()
        .unwrap();
    assert_eq!(schedule.obligations.len(), 1);
    assert_eq!(schedule.obligations[0].account, ap_vid);
    assert_eq!(schedule.obligations[0].ordinal, 2);
    assert!(schedule.expected_inflows.is_empty());
    let mut meter = Meter::new(procedure, None, None);
    let report =
        evaluate_cash_flow_solvency(procedure, &snapshot, &book, 30, &schedule, &mut meter)
            .unwrap();
    let unit = &report.units[&(usd.0, None)];
    assert_eq!(unit.liquid_cash, 100);
    assert_eq!(unit.maturing_obligations, 700);
    assert_eq!(unit.expected_inflows, 0);
    assert_eq!(unit.shortfall, 600);

    // An independently supplied schedule also cannot classify a receivable
    // as a liability, even when it carries genuine maturity and evidence.
    let mut forged = schedule.clone();
    let mut receivable = forged.obligations[0].clone();
    receivable.ordinal = 1;
    receivable.account = ar_vid;
    receivable.installments[0].amount = 600;
    forged.obligations.push(receivable);
    assert!(matches!(
        evaluate_cash_flow_solvency(
            procedure,
            &snapshot,
            &book,
            30,
            &forged,
            &mut meter,
        ),
        Err(LanternError::Parameter { message, .. })
            if message.contains("does not match any liability leg")
    ));

    // Having an AR schedule does not excuse an omitted AP schedule.
    *snapshot.entries.last_mut().unwrap() = make_posting(
        &book,
        VId(10),
        day(2026, 4, 1),
        EntryClass::ORIGINAL,
        legs.clone(),
        vec![InlineObligationTerms::to_extension_for_legs(&terms[..1], &legs).unwrap()],
        doc_oid,
    );
    let incomplete = schedule_from_inline_extensions(procedure, &snapshot, as_of)
        .unwrap()
        .unwrap();
    assert!(incomplete.obligations.is_empty());
    assert!(incomplete.expected_inflows.is_empty());
    assert!(matches!(
        evaluate_cash_flow_solvency(
            procedure,
            &snapshot,
            &book,
            30,
            &incomplete,
            &mut meter,
        ),
        Err(LanternError::Parameter { message, .. })
            if message.contains("incomplete obligation schedule")
    ));
}

#[cfg(test)]
#[test]
fn debit_maturity_is_neither_a_liability_nor_a_forecast_inflow() {
    let as_of = day(2026, 4, 30);
    let (mut snapshot, book, cash, payable, document) = test_fixture(as_of);
    let usd = book.units.lookup("USD").unwrap();
    let expense = account_vid(book.book_id, "6000");
    snapshot.entries.push(make_posting(
        &book,
        VId(10),
        day(2026, 3, 1),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, cash, Amount::new(usd, 100)),
            LegPayload::simple(Side::Credit, expense, Amount::new(usd, 100)),
        ],
        vec![
            InlineObligationTerms::to_receivable_extension(&[InlineObligationTerms {
                ordinal: 0,
                status: ObligationStatus::Contractual,
                installments: vec![ObligationInstallment {
                    due_date: day(2026, 3, 31),
                    amount: 100,
                }],
            }])
            .unwrap(),
        ],
        document,
    ));
    let procedure = crate::cutoff::SolvencyCashFlowTest::ID;
    // A debit-only extension is not a liability. The schedule object still
    // exists so a later omitted payable is an incomplete schedule, matching
    // the receivable-only refusal, rather than a missing extension.
    let debit_only = schedule_from_inline_extensions(procedure, &snapshot, as_of)
        .unwrap()
        .unwrap();
    assert!(debit_only.obligations.is_empty());
    assert!(debit_only.expected_inflows.is_empty());
    snapshot.entries.push(make_posting(
        &book,
        VId(11),
        day(2026, 3, 1),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, expense, Amount::new(usd, 200)),
            LegPayload::simple(Side::Credit, payable, Amount::new(usd, 200)),
        ],
        vec![
            InlineObligationTerms::to_extension(&[InlineObligationTerms {
                ordinal: 1,
                status: ObligationStatus::Contractual,
                installments: vec![ObligationInstallment {
                    due_date: day(2026, 5, 1),
                    amount: 200,
                }],
            }])
            .unwrap(),
        ],
        document,
    ));
    let schedule = schedule_from_inline_extensions(procedure, &snapshot, as_of)
        .unwrap()
        .unwrap();
    assert_eq!(schedule.obligations.len(), 1);
    assert_eq!(schedule.obligations[0].entry, VId(11));
    assert_eq!(schedule.obligations[0].installments[0].amount, 200);
    assert!(schedule.expected_inflows.is_empty());
}

#[cfg(test)]
#[test]
fn cash_flow_horizon_uses_maturity_not_booking_date() {
    let apr30 = day(2026, 4, 30);
    let (mut snapshot, book, cash_vid, ap_vid, doc_oid) = test_fixture(apr30);
    let exp_vid = account_vid(book.book_id, "6000");
    let usd = book.units.lookup("USD").unwrap();

    // Cash = 100 at Apr 30; Jan-recorded debt of 1,000 contractually due Dec 31.
    let e_cash_and_long_debt = make_posting(
        &book,
        VId(10),
        day(2026, 1, 1),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, cash_vid, Amount::new(usd, 100)),
            LegPayload::simple(Side::Debit, exp_vid, Amount::new(usd, 900)),
            LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 1_000)),
        ],
        vec![
            InlineObligationTerms::to_extension(&[InlineObligationTerms {
                ordinal: 2,
                status: ObligationStatus::Contractual,
                installments: vec![ObligationInstallment {
                    due_date: day(2026, 12, 31),
                    amount: 1_000,
                }],
            }])
            .unwrap(),
        ],
        doc_oid,
    );
    snapshot.entries.push(e_cash_and_long_debt);

    // 1. At Apr 30 with horizon 30 (through May 30), Jan-recorded debt 1000 due Dec 31
    // produces 0 obligations within 30 days -> solvent (0 findings).
    let schedule_dec31 =
        schedule_from_inline_extensions(crate::cutoff::SolvencyCashFlowTest::ID, &snapshot, apr30)
            .unwrap()
            .unwrap();
    let mut meter = Meter::new(crate::cutoff::SolvencyCashFlowTest::ID, None, None);
    let rep_dec31 = evaluate_cash_flow_solvency(
        crate::cutoff::SolvencyCashFlowTest::ID,
        &snapshot,
        &book,
        30,
        &schedule_dec31,
        &mut meter,
    )
    .unwrap();
    let u_dec31 = &rep_dec31.units[&(usd.0, None)];
    assert_eq!(u_dec31.liquid_cash, 100);
    assert_eq!(u_dec31.maturing_obligations, 0);
    assert_eq!(u_dec31.deferred_obligations, 1_000);
    assert_eq!(u_dec31.shortfall, 0);
    assert!(rep_dec31.findings.is_empty());

    // Changing only maturity of the 1,000 debt from Dec 31 to May 20 changes both
    // the certificate digest and the solvency conclusion (shortfall = 900).
    let mut schedule_may20 = schedule_dec31.clone();
    schedule_may20.obligations[0].installments[0].due_date = day(2026, 5, 20);
    let rep_may20 = evaluate_cash_flow_solvency(
        crate::cutoff::SolvencyCashFlowTest::ID,
        &snapshot,
        &book,
        30,
        &schedule_may20,
        &mut meter,
    )
    .unwrap();
    let u_may20 = &rep_may20.units[&(usd.0, None)];
    assert_ne!(u_dec31.certificate_digest, u_may20.certificate_digest);
    assert_eq!(u_may20.maturing_obligations, 1_000);
    assert_eq!(u_may20.shortfall, 900);
    assert_eq!(rep_may20.findings.len(), 1);

    // 2. Add debt 40 due May 15, boundary debt 35 due May 30 (inclusive at 30 days),
    // and boundary debt 50 due May 31 (excluded at 30 days, included at 31 days).
    for (vid, due, amt) in [
        (VId(11), day(2026, 5, 15), 40i128),
        (VId(12), day(2026, 5, 30), 35i128),
        (VId(13), day(2026, 5, 31), 50i128),
    ] {
        snapshot.entries.push(make_posting(
            &book,
            vid,
            day(2026, 4, 10),
            EntryClass::ORIGINAL,
            vec![
                LegPayload::simple(Side::Debit, exp_vid, Amount::new(usd, amt)),
                LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, amt)),
            ],
            vec![
                InlineObligationTerms::to_extension(&[InlineObligationTerms {
                    ordinal: 1,
                    status: ObligationStatus::Contractual,
                    installments: vec![ObligationInstallment {
                        due_date: due,
                        amount: amt,
                    }],
                }])
                .unwrap(),
            ],
            doc_oid,
        ));
    }

    // Horizon 30 days (Apr 30 ..= May 30): includes May 15 (40) + May 30 (35) = 75 <= cash 100.
    // May 31 (50) and Dec 31 (1000) are excluded (deferred = 1050).
    let proc_30 = crate::cutoff::SolvencyCashFlowTest::new().unwrap();
    let run_30 = run_over(&snapshot, &book, &proc_30).unwrap();
    assert!(run_30.findings.is_empty(), "75 maturing <= 100 cash");

    let sched =
        schedule_from_inline_extensions(crate::cutoff::SolvencyCashFlowTest::ID, &snapshot, apr30)
            .unwrap()
            .unwrap();
    let rep_30 = evaluate_cash_flow_solvency(
        crate::cutoff::SolvencyCashFlowTest::ID,
        &snapshot,
        &book,
        30,
        &sched,
        &mut meter,
    )
    .unwrap();
    let u_30 = &rep_30.units[&(usd.0, None)];
    assert_eq!(u_30.maturing_obligations, 75);
    assert_eq!(u_30.deferred_obligations, 1_050);
    assert_eq!(u_30.shortfall, 0);

    // Horizon 31 days (Apr 30 ..= May 31): includes May 31 (50) -> maturing = 125 > cash 100 -> shortfall 25.
    let proc_31 = crate::cutoff::SolvencyCashFlowTest::with(
        Params::defaults(crate::cutoff::SolvencyCashFlowTest::ID)
            .unwrap()
            .set("horizon_days", 31)
            .unwrap(),
    );
    let run_31 = run_over(&snapshot, &book, &proc_31).unwrap();
    assert_eq!(run_31.findings.len(), 1);
    assert_eq!(run_31.findings[0].statistic.value, 25);
    assert!(
        run_31.findings[0]
            .narrative
            .contains("maturing_obligations=125")
    );
}

#[cfg(test)]
#[test]
fn settlements_and_commitments_are_counted_once() {
    let apr30 = day(2026, 4, 30);
    let (mut snapshot, book, cash_vid, ap_vid, doc_oid) = test_fixture(apr30);
    let exp_vid = account_vid(book.book_id, "6000");
    let usd = book.units.lookup("USD").unwrap();

    // Cash = 200 on Jan 1; Invoice of 150 on Apr 1 with two installments: 60 due May 10, 90 due Jun 15.
    let e_inv = make_posting(
        &book,
        VId(20),
        day(2026, 4, 1),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, cash_vid, Amount::new(usd, 200)),
            LegPayload::simple(Side::Debit, exp_vid, Amount::new(usd, 150)),
            LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 350)),
        ],
        Vec::new(),
        doc_oid,
    );
    let inv_ref = EntryRef {
        vid: e_inv.vid,
        entry_digest: e_inv.entry.entry_digest,
    };
    snapshot.entries.push(e_inv);

    // Partial settlement of 100 on Apr 20 against (VId(20), 2): reduces cash to 100 and open liability from 350 to 250.
    let mut pay_leg = LegPayload::simple(Side::Debit, ap_vid, Amount::new(usd, 100));
    pay_leg.settles.push(Settlement {
        target: inv_ref,
        ordinal: 2,
        amount: Amount::new(usd, 100),
    });
    let e_pay = make_posting(
        &book,
        VId(21),
        day(2026, 4, 20),
        EntryClass::ORIGINAL,
        vec![
            pay_leg,
            LegPayload::simple(Side::Credit, cash_vid, Amount::new(usd, 100)),
        ],
        Vec::new(),
        doc_oid,
    );
    snapshot.entries.push(e_pay);

    // A PENDING entry attempting to settle another 50 must be ignored (never relieves open liability).
    let mut pending_leg = LegPayload::simple(Side::Debit, ap_vid, Amount::new(usd, 50));
    pending_leg.settles.push(Settlement {
        target: inv_ref,
        ordinal: 2,
        amount: Amount::new(usd, 50),
    });
    let e_pending = make_posting(
        &book,
        VId(22),
        day(2026, 4, 25),
        EntryClass::PENDING,
        vec![
            pending_leg,
            LegPayload::simple(Side::Credit, cash_vid, Amount::new(usd, 50)),
        ],
        Vec::new(),
        doc_oid,
    );
    snapshot.entries.push(e_pending);

    let ev_ref = EvidenceRef {
        document_oid: doc_oid,
        doc_commit: [0xaa; 32],
        role: 1,
    };

    // Original installments: 160 due May 10, 190 due Jun 15 (total 350).
    // After the 100 partial settlement is applied once in chronological order:
    // - May 10 installment has 160 - 100 = 60 remaining (maturing within 30 days);
    // - Jun 15 installment has 190 remaining (deferred outside 30 days).
    // Also include:
    // - A commitment linked via `settles_entry: Some((VId(20), 2))` for 60 (must NOT double-count);
    // - An off-ledger commitment `COMM-RENT` for 70 due May 20 (counted once -> maturing_commitments = 70).
    // Total due within 30 days = 60 + 70 = 130 vs liquid_cash 100 -> shortfall = 30.
    let schedule = AuthenticatedObligationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: book.book_id,
        known_at: CommitSeq(50),
        as_of: apr30,
        unit_filter: None,
        entity_filter: None,
        obligations: vec![ScheduledObligation {
            entry: VId(20),
            ordinal: 2,
            account: ap_vid,
            unit: usd,
            entity: None,
            status: ObligationStatus::Contractual,
            installments: vec![
                ObligationInstallment {
                    due_date: day(2026, 5, 10),
                    amount: 160,
                },
                ObligationInstallment {
                    due_date: day(2026, 6, 15),
                    amount: 190,
                },
            ],
            evidence_refs: vec![ev_ref],
        }],
        commitments: vec![
            DeclaredCommitment {
                commitment_id: "COMM-INV20-INSTALLMENT1".into(),
                due_date: day(2026, 5, 10),
                amount: Amount::new(usd, 60),
                entity: None,
                settles_entry: Some((VId(20), 2)),
                evidence_refs: vec![ev_ref],
            },
            DeclaredCommitment {
                commitment_id: "COMM-LEASE-MAY".into(),
                due_date: day(2026, 5, 20),
                amount: Amount::new(usd, 70),
                entity: None,
                settles_entry: None,
                evidence_refs: vec![ev_ref],
            },
        ],
        expected_inflows: Vec::new(),
    };

    let mut meter = Meter::new(crate::cutoff::SolvencyCashFlowTest::ID, None, None);
    let report = evaluate_cash_flow_solvency(
        crate::cutoff::SolvencyCashFlowTest::ID,
        &snapshot,
        &book,
        30,
        &schedule,
        &mut meter,
    )
    .unwrap();
    let unit_rep = &report.units[&(usd.0, None)];
    assert_eq!(unit_rep.liquid_cash, 100);
    assert_eq!(unit_rep.maturing_obligations, 60);
    assert_eq!(unit_rep.deferred_obligations, 190);
    assert_eq!(unit_rep.maturing_commitments, 70);
    assert_eq!(unit_rep.shortfall, 30);

    // Duplicate commitment_id or missing open liability in schedule is refused.
    let mut dup_comm = schedule.clone();
    dup_comm.commitments.push(schedule.commitments[1].clone());
    assert!(
        evaluate_cash_flow_solvency(
            crate::cutoff::SolvencyCashFlowTest::ID,
            &snapshot,
            &book,
            30,
            &dup_comm,
            &mut meter,
        )
        .is_err()
    );

    let mut omitted = schedule.clone();
    omitted.obligations.clear();
    assert!(
        evaluate_cash_flow_solvency(
            crate::cutoff::SolvencyCashFlowTest::ID,
            &snapshot,
            &book,
            30,
            &omitted,
            &mut meter,
        )
        .is_err()
    );
}

#[cfg(test)]
#[test]
fn cash_flow_expected_inflows_respect_the_schedule_scope() {
    let as_of = day(2026, 4, 30);
    let (snapshot, book, _, _, document) = test_fixture(as_of);
    let usd = book.units.lookup("USD").unwrap();
    let eur = book.units.lookup("EUR").unwrap();
    let entity = VId(70);
    let evidence = EvidenceRef {
        document_oid: document,
        doc_commit: [0xaa; 32],
        role: 1,
    };
    let schedule = AuthenticatedObligationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: book.book_id,
        known_at: snapshot.coordinate.known_at,
        as_of,
        unit_filter: Some(usd),
        entity_filter: Some(entity),
        obligations: Vec::new(),
        commitments: vec![DeclaredCommitment {
            commitment_id: "RENT".into(),
            due_date: day(2026, 5, 10),
            amount: Amount::new(usd, 100),
            entity: Some(entity),
            settles_entry: None,
            evidence_refs: vec![evidence],
        }],
        expected_inflows: vec![ExpectedInflow {
            inflow_id: "RECEIPT".into(),
            due_date: day(2026, 5, 10),
            amount: Amount::new(usd, 60),
            entity: Some(entity),
            evidence_refs: vec![evidence],
        }],
    };
    let procedure = crate::cutoff::SolvencyCashFlowTest::ID;
    let evaluate = |schedule: &AuthenticatedObligationSchedule| {
        let mut meter = Meter::new(procedure, None, None);
        evaluate_cash_flow_solvency(procedure, &snapshot, &book, 30, schedule, &mut meter)
    };
    let report = evaluate(&schedule).unwrap();
    assert_eq!(report.units.len(), 1);
    let unit = &report.units[&(usd.0, Some(entity))];
    assert_eq!(unit.expected_inflows, 60);
    assert_eq!(unit.shortfall, 40);
    assert_eq!(unit.closure_documents, vec![document]);

    // Neither a different currency nor an unnamed/different entity may add a
    // second result outside the requested scope. Validate even an inflow whose
    // due date lies beyond the horizon, as for commitments and obligations.
    for due_date in [day(2026, 5, 10), day(2026, 6, 10)] {
        let mut wrong_unit = schedule.clone();
        wrong_unit.expected_inflows[0].amount = Amount::new(eur, 60);
        wrong_unit.expected_inflows[0].due_date = due_date;
        assert!(matches!(
            evaluate(&wrong_unit),
            Err(LanternError::Parameter { name, message, .. })
                if name == "expected_inflows" && message.contains("unit_filter")
        ));
        for wrong_entity in [None, Some(VId(71))] {
            let mut wrong_scope = schedule.clone();
            wrong_scope.expected_inflows[0].entity = wrong_entity;
            wrong_scope.expected_inflows[0].due_date = due_date;
            assert!(matches!(
                evaluate(&wrong_scope),
                Err(LanternError::Parameter { name, message, .. })
                    if name == "expected_inflows" && message.contains("entity_filter")
            ));
        }
    }
}

#[cfg(test)]
#[test]
fn solvency_schedules_require_retained_documents_even_without_postings() {
    let as_of = day(2026, 4, 30);
    let (mut snapshot, book, cash, _, document) = test_fixture(as_of);
    let usd = book.units.lookup("USD").unwrap();
    let evidence = EvidenceRef {
        document_oid: document,
        doc_commit: [0xaa; 32],
        role: 1,
    };
    let mut cash_schedule = AuthenticatedObligationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: book.book_id,
        known_at: snapshot.coordinate.known_at,
        as_of,
        unit_filter: None,
        entity_filter: None,
        obligations: Vec::new(),
        commitments: vec![DeclaredCommitment {
            commitment_id: "OFF-LEDGER".into(),
            due_date: as_of,
            amount: Amount::new(usd, 100),
            entity: None,
            settles_entry: None,
            evidence_refs: vec![evidence],
        }],
        expected_inflows: Vec::new(),
    };
    let cash_procedure = crate::cutoff::SolvencyCashFlowTest::ID;
    let evaluate_cash = |snapshot: &Snapshot, schedule: &AuthenticatedObligationSchedule| {
        let mut meter = Meter::new(cash_procedure, None, None);
        evaluate_cash_flow_solvency(cash_procedure, snapshot, &book, 30, schedule, &mut meter)
    };
    let report = evaluate_cash(&snapshot, &cash_schedule).unwrap();
    assert_eq!(report.units[&(usd.0, None)].shortfall, 100);
    let mut wrong_commitment = cash_schedule.clone();
    wrong_commitment.commitments[0].evidence_refs[0].doc_commit = [0xbb; 32];
    assert!(matches!(
        evaluate_cash(&snapshot, &wrong_commitment),
        Err(LanternError::Parameter { name, message, .. })
            if name == "evidence_refs" && message.contains("commitment")
    ));
    let retained = snapshot.documents.clone();
    snapshot.documents.clear();
    assert!(matches!(
        evaluate_cash(&snapshot, &cash_schedule),
        Err(LanternError::Parameter { name, .. }) if name == "evidence_refs"
    ));

    cash_schedule.commitments.clear();
    cash_schedule.expected_inflows.push(ExpectedInflow {
        inflow_id: "OFF-LEDGER-RECEIPT".into(),
        due_date: as_of,
        amount: Amount::new(usd, 100),
        entity: None,
        evidence_refs: vec![evidence],
    });
    assert!(matches!(
        evaluate_cash(&snapshot, &cash_schedule),
        Err(LanternError::Parameter { name, .. }) if name == "evidence_refs"
    ));
    snapshot.documents = retained;
    let report = evaluate_cash(&snapshot, &cash_schedule).unwrap();
    assert_eq!(report.units[&(usd.0, None)].expected_inflows, 100);

    let valuation_schedule = AuthenticatedValuationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: book.book_id,
        known_at: snapshot.coordinate.known_at,
        as_of,
        caller_principal: VId(7),
        unit_filter: None,
        entity_filter: None,
        valuations: vec![DeclaredValuationInput {
            valuation_id: "CASH-VALUATION".into(),
            subject: ValuationSubject::Account(cash),
            entity: None,
            unit: usd,
            basis_law: ValuationBasisLaw::SignedDelta,
            applicability: ValuationApplicabilityLaw::ExactAsOf {
                effective_date: as_of,
            },
            signed_amount: 100,
            recorded_at: CommitSeq(20),
            authority: VId(7),
            supersedes: None,
            evidence_refs: vec![evidence],
        }],
    };
    let balance_procedure = crate::cutoff::SolvencyBalanceSheetTest::ID;
    let evaluate_balance = |snapshot: &Snapshot| {
        let mut meter = Meter::new(balance_procedure, None, None);
        evaluate_balance_sheet_solvency(
            balance_procedure,
            snapshot,
            &book,
            0,
            &valuation_schedule,
            &mut meter,
        )
    };
    let report = evaluate_balance(&snapshot).unwrap();
    assert_eq!(report.units[&(usd.0, None)].valued_asset_basis, 100);
    snapshot.documents.clear();
    assert!(matches!(
        evaluate_balance(&snapshot),
        Err(LanternError::Parameter { name, .. }) if name == "evidence_refs"
    ));
}

#[cfg(test)]
#[test]
fn cash_flow_findings_never_truncate_their_accounting_basis() {
    let as_of = day(2026, 4, 30);
    let (mut snapshot, book, _, payable, document) = test_fixture(as_of);
    let usd = book.units.lookup("USD").unwrap();
    let expense = account_vid(book.book_id, "6000");
    // All generated entries are known at the snapshot and owe one unit. The
    // scheduled finding must cite the payable account, every entry, and the
    // schedule document. The unscheduled screen needs no schedule document.
    snapshot.coordinate.known_at = CommitSeq(u64::try_from(MAX_CITES).unwrap() + 10);
    let mut schedule = AuthenticatedObligationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: book.book_id,
        known_at: snapshot.coordinate.known_at,
        as_of,
        unit_filter: None,
        entity_filter: None,
        obligations: Vec::new(),
        commitments: Vec::new(),
        expected_inflows: Vec::new(),
    };
    let procedure = crate::cutoff::SolvencyCashFlowTest::ID;
    for count in 1..=MAX_CITES {
        let vid = VId(u128::try_from(count + 10).unwrap());
        snapshot.entries.push(make_posting(
            &book,
            vid,
            as_of,
            EntryClass::ORIGINAL,
            vec![
                LegPayload::simple(Side::Debit, expense, Amount::new(usd, 1)),
                LegPayload::simple(Side::Credit, payable, Amount::new(usd, 1)),
            ],
            Vec::new(),
            document,
        ));
        schedule.obligations.push(ScheduledObligation {
            entry: vid,
            ordinal: 1,
            account: payable,
            unit: usd,
            entity: None,
            status: ObligationStatus::Contractual,
            installments: vec![ObligationInstallment {
                due_date: as_of,
                amount: 1,
            }],
            evidence_refs: vec![EvidenceRef {
                document_oid: document,
                doc_commit: [0xaa; 32],
                role: 1,
            }],
        });
        if count < MAX_CITES - 3 {
            continue;
        }
        let mut meter = Meter::new(procedure, None, None);
        let scheduled =
            evaluate_cash_flow_solvency(procedure, &snapshot, &book, 30, &schedule, &mut meter)
                .map(|report| report.findings);
        let mut meter = Meter::new(procedure, None, None);
        let position = CashFlowPosition::select(&snapshot, 6).unwrap();
        let unscheduled =
            run_unscheduled_book_screen(procedure, 6, &snapshot, &book, 30, &mut meter, position);
        for (result, needed, has_document) in [
            (scheduled, count + 2, true),
            (unscheduled, count + 1, false),
        ] {
            if needed > MAX_CITES {
                assert!(matches!(
                    result,
                    Err(LanternError::Parameter { name, message, .. })
                        if name == "scope" && message.contains("no contributing")
                ));
                continue;
            }
            let findings = result.unwrap();
            assert_eq!(findings.len(), 1);
            let finding = &findings[0];
            assert_eq!(finding.statistic.value, i128::try_from(count).unwrap());
            assert_eq!(finding.cites.len(), needed);
            assert!(finding.cites.contains(&Cite::Account(payable)));
            assert_eq!(
                finding.cites.contains(&Cite::Document(document)),
                has_document
            );
            for entry in snapshot.entries.iter().filter(|entry| entry.posts()) {
                assert!(finding.cites.contains(&Cite::Entry(entry.vid)));
            }
        }
    }
}

#[cfg(test)]
#[test]
fn horizon_day_arithmetic_is_checked() {
    let apr30 = day(2026, 4, 30);
    let may30 = day(2026, 5, 30);
    let may31 = day(2026, 5, 31);

    // Valid inclusive horizon endpoints.
    assert_eq!(
        checked_horizon_end("solvency.cash_flow_test", apr30, 30).unwrap(),
        may30
    );
    assert_eq!(
        checked_horizon_end("solvency.cash_flow_test", apr30, 31).unwrap(),
        may31
    );

    // horizon_days == 0 is refused.
    assert!(matches!(
        checked_horizon_end("solvency.cash_flow_test", apr30, 0),
        Err(LanternError::Parameter { name, .. }) if name == "horizon_days"
    ));

    // horizon_days == u32::MAX (> i32::MAX) is refused without narrowing cast to negative.
    assert!(matches!(
        checked_horizon_end("solvency.cash_flow_test", apr30, u32::MAX),
        Err(LanternError::Parameter { name, .. }) if name == "horizon_days"
    ));
    assert!(matches!(
        checked_horizon_end(
            "solvency.cash_flow_test",
            apr30,
            u32::try_from(i32::MAX).unwrap().saturating_add(1),
        ),
        Err(LanternError::Parameter { name, .. }) if name == "horizon_days"
    ));

    // Civil-date extrema overflow (DateDay(i32::MAX) + 1) is refused without saturation.
    assert!(matches!(
        checked_horizon_end("solvency.cash_flow_test", DateDay(i32::MAX), 1),
        Err(LanternError::Parameter { name, .. }) if name == "horizon_days"
    ));
    assert_eq!(
        checked_horizon_end("solvency.cash_flow_test", DateDay(i32::MIN), 10).unwrap(),
        DateDay(i32::MIN.saturating_add(10))
    );
}

#[cfg(test)]
fn balance_sheet_fixture(
    as_of: DateDay,
) -> (Snapshot, BookContext, VId, VId, VId, VId, VId, VId, Oid) {
    let (mut snapshot, book, cash_vid, ap_vid, doc_oid) = test_fixture(as_of);
    let usd = book.units.lookup("USD").unwrap();
    let equip_vid = account_vid(book.book_id, "1510");
    let accum_dep_vid = account_vid(book.book_id, "1590");
    let eq_vid = account_vid(book.book_id, "3000");
    let exp_vid = account_vid(book.book_id, "6000");

    for (vid, code, name, account_type, normal_balance) in [
        (equip_vid, "1510", "Equipment", 1u8, 0u8),
        (accum_dep_vid, "1590", "Accumulated Depreciation", 1u8, 1u8),
        (eq_vid, "3000", "Retained Earnings", 3u8, 1u8),
    ] {
        snapshot.accounts.insert(
            vid,
            AccountRow {
                vid,
                code: code.into(),
                name: name.into(),
                account_type,
                normal_balance,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                created_at: CommitSeq(1),
                limit: None,
            },
        );
    }

    (
        snapshot,
        book,
        cash_vid,
        equip_vid,
        accum_dep_vid,
        ap_vid,
        eq_vid,
        exp_vid,
        doc_oid,
    )
}

#[cfg(test)]
#[test]
fn contra_assets_reduce_the_declared_asset_basis() {
    let mar31 = day(2026, 3, 31);
    let (mut snapshot, book, _cash_vid, equip_vid, accum_dep_vid, ap_vid, eq_vid, exp_vid, doc_oid) =
        balance_sheet_fixture(mar31);
    let usd = book.units.lookup("USD").unwrap();

    // Balanced entry 1: Dr Equipment 1510 = 100.00 (10,000) / Cr Liability 2000 = 50.00 (5,000) / Cr Equity 3000 = 50.00 (5,000).
    let e_fund = make_posting(
        &book,
        VId(10),
        day(2026, 3, 1),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, equip_vid, Amount::new(usd, 10_000)),
            LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 5_000)),
            LegPayload::simple(Side::Credit, eq_vid, Amount::new(usd, 5_000)),
        ],
        Vec::new(),
        doc_oid,
    );
    // Balanced entry 2: Dr Expense 6000 = 80.00 (8,000) / Cr Contra-Asset 1590 = 80.00 (8,000).
    let e_dep = make_posting(
        &book,
        VId(11),
        day(2026, 3, 15),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, exp_vid, Amount::new(usd, 8_000)),
            LegPayload::simple(Side::Credit, accum_dep_vid, Amount::new(usd, 8_000)),
        ],
        Vec::new(),
        doc_oid,
    );
    snapshot.entries.push(e_fund);
    snapshot.entries.push(e_dep);

    // 1. Unscheduled balance-sheet test preserves signed contra-asset (-8,000):
    // net assets = 10,000 - 8,000 = 2,000 vs liabilities 5,000 -> exact deficit 3,000.
    let proc = crate::cutoff::SolvencyBalanceSheetTest::new().unwrap();
    let run_res = run_over(&snapshot, &book, &proc).unwrap();
    assert_eq!(run_res.findings.len(), 1);
    assert_eq!(run_res.findings[0].statistic.name, "insolvency_deficit");
    assert_eq!(run_res.findings[0].statistic.value, 3_000);
    assert!(
        run_res.findings[0]
            .cites
            .contains(&Cite::Account(equip_vid))
    );
    assert!(
        run_res.findings[0]
            .cites
            .contains(&Cite::Account(accum_dep_vid))
    );
    assert!(run_res.findings[0].cites.contains(&Cite::Account(ap_vid)));
    assert!(run_res.findings[0].cites.contains(&Cite::Entry(VId(10))));
    assert!(run_res.findings[0].cites.contains(&Cite::Entry(VId(11))));

    // 2. Explicit valuation schedule evaluation with empty valuations agrees
    // with the signed book basis (`book_asset_basis = 2_000`, `deficit = 3_000`).
    let mut meter = Meter::new(crate::cutoff::SolvencyBalanceSheetTest::ID, None, None);
    let empty_sched = AuthenticatedValuationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: book.book_id,
        known_at: snapshot.coordinate.known_at,
        as_of: mar31,
        caller_principal: VId(7),
        unit_filter: None,
        entity_filter: None,
        valuations: Vec::new(),
    };
    let rep = evaluate_balance_sheet_solvency(
        crate::cutoff::SolvencyBalanceSheetTest::ID,
        &snapshot,
        &book,
        0,
        &empty_sched,
        &mut meter,
    )
    .unwrap();
    let u = &rep.units[&(usd.0, None)];
    assert_eq!(u.book_asset_basis, 2_000);
    assert_eq!(u.valued_asset_basis, 2_000);
    assert_eq!(u.book_liabilities, 5_000);
    assert_eq!(u.valued_liabilities, 5_000);
    assert_eq!(u.deficit, 3_000);

    // 3. Explicit zero and negative absolute valuations on Equipment 1510 are
    // preserved without clamping (`0 - 8,000 = -8,000` -> deficit 13,000;
    // `-1,000 - 8,000 = -9,000` -> deficit 14,000), and haircuts never improve
    // a negative net asset basis.
    let ev_ref = EvidenceRef {
        document_oid: doc_oid,
        doc_commit: [0xaa; 32],
        role: 1,
    };
    for (abs_val, expected_valued_assets, expected_deficit) in [
        (0i128, -8_000i128, 13_000i128),
        (-1_000i128, -9_000i128, 14_000i128),
    ] {
        let sched = AuthenticatedValuationSchedule {
            valuations: vec![DeclaredValuationInput {
                valuation_id: "VAL-EQUIP-ABS".into(),
                subject: ValuationSubject::Account(equip_vid),
                entity: None,
                unit: usd,
                basis_law: ValuationBasisLaw::AbsoluteSignedBasis,
                applicability: ValuationApplicabilityLaw::ExactAsOf {
                    effective_date: mar31,
                },
                signed_amount: abs_val,
                recorded_at: CommitSeq(20),
                authority: VId(7),
                supersedes: None,
                evidence_refs: vec![ev_ref],
            }],
            ..empty_sched.clone()
        };
        for haircut_bps in [0i128, 5_000, 10_000] {
            let r = evaluate_balance_sheet_solvency(
                crate::cutoff::SolvencyBalanceSheetTest::ID,
                &snapshot,
                &book,
                haircut_bps,
                &sched,
                &mut meter,
            )
            .unwrap();
            let unit_res = &r.units[&(usd.0, None)];
            assert_eq!(unit_res.book_asset_basis, 2_000);
            assert_eq!(unit_res.valued_asset_basis, expected_valued_assets);
            assert_eq!(unit_res.adjusted_assets, expected_valued_assets);
            assert_eq!(unit_res.deficit, expected_deficit);
        }
    }
}

#[cfg(test)]
#[test]
fn historical_register_assertion_is_not_current_fair_value() {
    use fa_journal::attestation::{
        Attestation, AttestationClaim, CapabilityBinding, RegisterEqualsClaim, StoredAttestation,
        Subject,
    };
    use fa_policy::Profile;

    let apr30 = day(2026, 4, 30);
    let (
        mut snapshot,
        book,
        cash_vid,
        _equip_vid,
        _accum_dep_vid,
        ap_vid,
        eq_vid,
        exp_vid,
        doc_oid,
    ) = balance_sheet_fixture(apr30);
    let usd = book.units.lookup("USD").unwrap();

    // At CommitSeq(10) on Apr 1: Cash 1000 = 100.00 (10,000), Debt 2000 = 50.00 (5,000), Equity 3000 = 50.00 (5,000).
    snapshot.entries.push(make_posting(
        &book,
        VId(10),
        day(2026, 4, 1),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, cash_vid, Amount::new(usd, 10_000)),
            LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 5_000)),
            LegPayload::simple(Side::Credit, eq_vid, Amount::new(usd, 5_000)),
        ],
        Vec::new(),
        doc_oid,
    ));

    // At CommitSeq(11) on Apr 15: spend 80.00 (8,000) of Cash -> remaining Cash = 2,000 vs Debt 5,000 -> deficit = 3,000.
    snapshot.entries.push(make_posting(
        &book,
        VId(11),
        day(2026, 4, 15),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, exp_vid, Amount::new(usd, 8_000)),
            LegPayload::simple(Side::Credit, cash_vid, Amount::new(usd, 8_000)),
        ],
        Vec::new(),
        doc_oid,
    ));

    let proc = crate::cutoff::SolvencyBalanceSheetTest::new().unwrap();
    let before_att = run_over(&snapshot, &book, &proc).unwrap();
    assert_eq!(before_att.findings.len(), 1);
    assert_eq!(before_att.findings[0].statistic.value, 3_000);

    // Record a valid historical RegisterEquals attestation evaluated at CommitSeq(10)
    // (where Cash was 10,000) into `snapshot.attestations`.
    let hist_claim = RegisterEqualsClaim {
        account: cash_vid,
        unit_id: usd.0,
        period: "2026-04".into(),
        entity: None,
        mantissa: 10_000,
        as_of_effective: apr30,
        evaluated_known_at: CommitSeq(10),
        fold_digest: [0x11; 32],
    };
    let cell_digest = hist_claim.cell_digest();
    snapshot.attestations.insert(
        VId(900),
        StoredAttestation {
            attestation: Attestation {
                book_id: book.book_id,
                claim: AttestationClaim::RegisterEquals(hist_claim),
                subject: Subject::Cell(cell_digest),
                principal: VId(7),
                evidence_refs: vec![doc_oid],
            },
            signed_digest: [0x22; 32],
            binding: CapabilityBinding {
                profile: Profile::Human,
                capability_commitment: [0x33; 32],
            },
            signature: None,
        },
    );

    // Neither `SolvencyBalanceSheetTest` nor `evaluate_balance_sheet_solvency`
    // may infer valuation authority from the historical `RegisterEquals` claim.
    let after_att = run_over(&snapshot, &book, &proc).unwrap();
    assert_eq!(after_att.findings, before_att.findings);
    assert_eq!(after_att.findings[0].statistic.value, 3_000);

    let mut meter = Meter::new(crate::cutoff::SolvencyBalanceSheetTest::ID, None, None);
    let sched = AuthenticatedValuationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: book.book_id,
        known_at: snapshot.coordinate.known_at,
        as_of: apr30,
        caller_principal: VId(7),
        unit_filter: None,
        entity_filter: None,
        valuations: Vec::new(),
    };
    let rep = evaluate_balance_sheet_solvency(
        crate::cutoff::SolvencyBalanceSheetTest::ID,
        &snapshot,
        &book,
        0,
        &sched,
        &mut meter,
    )
    .unwrap();
    let u = &rep.units[&(usd.0, None)];
    assert_eq!(u.book_asset_basis, 2_000);
    assert_eq!(u.valued_asset_basis, 2_000);
    assert_eq!(u.deficit, 3_000);
    assert!(u.applied_valuations.is_empty());
}

#[cfg(test)]
#[test]
fn explicit_valuation_inputs_are_visible_applicable_and_cited() {
    let apr30 = day(2026, 4, 30);
    let (mut snapshot, book, _cash_vid, equip_vid, accum_dep_vid, ap_vid, eq_vid, exp_vid, doc_oid) =
        balance_sheet_fixture(apr30);
    let usd = book.units.lookup("USD").unwrap();
    let eur = book.units.lookup("EUR").unwrap();

    let doc2_oid = fa_journal::evidence::document_oid(book.book_id, &[0xbb; 32]);
    snapshot.documents.insert(
        doc2_oid,
        crate::snapshot::SnapshotDocument {
            kind: 1,
            grade: 1,
            uploader: VId(7),
        },
    );

    // Register an instrument carried in `equip_vid` (`1510`) so we can test
    // instrument valuation and double-application prevention.
    let inst_vid = VId(500);
    snapshot.rea.instruments.insert(
        inst_vid,
        fa_journal::rea::InstrumentRow {
            vid: inst_vid,
            code: "INST-EQUIP-1".into(),
            name: "Equipment Lease Contract".into(),
            kind: fa_model::InstrumentKind::Contract,
            unit: usd,
            held_at_party: VId(7),
            mirrors_account: equip_vid,
            external_ids: Vec::new(),
            created_at: CommitSeq(2),
        },
    );

    // Post Equipment 10,000, Contra-Asset -8,000 (net book assets = 2,000), Liability = 5,000 (deficit = 3,000).
    snapshot.entries.push(make_posting(
        &book,
        VId(10),
        day(2026, 4, 1),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, equip_vid, Amount::new(usd, 10_000)),
            LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 5_000)),
            LegPayload::simple(Side::Credit, eq_vid, Amount::new(usd, 5_000)),
        ],
        Vec::new(),
        doc_oid,
    ));
    snapshot.entries.push(make_posting(
        &book,
        VId(11),
        day(2026, 4, 15),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, exp_vid, Amount::new(usd, 8_000)),
            LegPayload::simple(Side::Credit, accum_dep_vid, Amount::new(usd, 8_000)),
        ],
        Vec::new(),
        doc_oid,
    ));

    let ev1 = EvidenceRef {
        document_oid: doc_oid,
        doc_commit: [0xaa; 32],
        role: 1,
    };
    let ev2 = EvidenceRef {
        document_oid: doc2_oid,
        doc_commit: [0xbb; 32],
        role: 1,
    };

    let base_sched = AuthenticatedValuationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: book.book_id,
        known_at: CommitSeq(50),
        as_of: apr30,
        caller_principal: VId(7),
        unit_filter: None,
        entity_filter: None,
        valuations: Vec::new(),
    };
    let mut meter = Meter::new(crate::cutoff::SolvencyBalanceSheetTest::ID, None, None);

    // 1. Applicable valuation input (`VAL-1` = +1,000 delta on 1510 at CommitSeq(20))
    // superseded by `VAL-2` (+2,200 delta on 1510 at CommitSeq(25)):
    // valued_asset_basis = 2,000 + 2,200 = 4,200 vs liabilities 5,000 -> deficit = 800.
    // Both documents (`doc_oid` and `doc2_oid`) are cited in the finding closure.
    let sched_exact = AuthenticatedValuationSchedule {
        valuations: vec![
            DeclaredValuationInput {
                valuation_id: "VAL-1".into(),
                subject: ValuationSubject::Account(equip_vid),
                entity: None,
                unit: usd,
                basis_law: ValuationBasisLaw::SignedDelta,
                applicability: ValuationApplicabilityLaw::ExactAsOf {
                    effective_date: apr30,
                },
                signed_amount: 1_000,
                recorded_at: CommitSeq(20),
                authority: VId(7),
                supersedes: None,
                evidence_refs: vec![ev1],
            },
            DeclaredValuationInput {
                valuation_id: "VAL-2".into(),
                subject: ValuationSubject::Account(equip_vid),
                entity: None,
                unit: usd,
                basis_law: ValuationBasisLaw::SignedDelta,
                applicability: ValuationApplicabilityLaw::ExactAsOf {
                    effective_date: apr30,
                },
                signed_amount: 2_200,
                recorded_at: CommitSeq(25),
                authority: VId(7),
                supersedes: Some("VAL-1".into()),
                evidence_refs: vec![ev2],
            },
        ],
        ..base_sched.clone()
    };

    let rep_exact = evaluate_balance_sheet_solvency(
        crate::cutoff::SolvencyBalanceSheetTest::ID,
        &snapshot,
        &book,
        0,
        &sched_exact,
        &mut meter,
    )
    .unwrap();
    let u_exact = &rep_exact.units[&(usd.0, None)];
    assert_eq!(u_exact.book_asset_basis, 2_000);
    assert_eq!(u_exact.valued_asset_basis, 4_200);
    assert_eq!(u_exact.deficit, 800);
    assert_eq!(u_exact.applied_valuations.len(), 1);
    assert_eq!(u_exact.applied_valuations[0].valuation_id, "VAL-2");
    assert_eq!(
        u_exact.applied_valuations[0].superseded_ids,
        vec!["VAL-1".to_string()]
    );
    assert_eq!(rep_exact.findings.len(), 1);
    assert_eq!(rep_exact.findings[0].statistic.value, 800);
    assert!(
        rep_exact.findings[0]
            .cites
            .contains(&Cite::Document(doc_oid))
    );
    assert!(
        rep_exact.findings[0]
            .cites
            .contains(&Cite::Document(doc2_oid))
    );
    assert!(
        rep_exact.findings[0]
            .narrative
            .contains("VAL-2:signed_delta:exact_as_of(2026-04-30)")
    );

    // 2. Changing ONLY valuation applicability (`ExactAsOf` -> `EffectiveWindow`)
    // changes the schedule digest and certificate digest even with identical amounts.
    let mut sched_window = sched_exact.clone();
    sched_window.valuations[1].applicability = ValuationApplicabilityLaw::EffectiveWindow {
        effective_from: day(2026, 4, 1),
        effective_through: apr30,
    };
    let rep_window = evaluate_balance_sheet_solvency(
        crate::cutoff::SolvencyBalanceSheetTest::ID,
        &snapshot,
        &book,
        0,
        &sched_window,
        &mut meter,
    )
    .unwrap();
    let u_window = &rep_window.units[&(usd.0, None)];
    assert_eq!(u_window.deficit, 800);
    assert_ne!(rep_exact.schedule_digest, rep_window.schedule_digest);
    assert_ne!(u_exact.certificate_digest, u_window.certificate_digest);

    // 3. Inline valuation terms (`fa:solvency-valuation:v1`) round-trip through
    // `SolvencyBalanceSheetTest` and produce the exact same finding.
    let mut inline_snap = snapshot.clone();
    inline_snap.entries[1].entry = {
        let mut p = inline_snap.entries[1].entry.proposal.clone();
        p.schema_minor = fa_model::entry::EXTENSIONS_MINOR;
        p.extensions = vec![
            InlineValuationTerms::to_extension(&[InlineValuationTerms {
                valuation_id: "VAL-INLINE-2".into(),
                subject: ValuationSubject::Account(equip_vid),
                entity: None,
                unit: usd,
                basis_law: ValuationBasisLaw::SignedDelta,
                applicability: ValuationApplicabilityLaw::ExactAsOf {
                    effective_date: apr30,
                },
                signed_amount: 2_200,
                supersedes: None,
            }])
            .unwrap(),
        ];
        p.seal(Vec::new(), None).unwrap()
    };
    let proc = crate::cutoff::SolvencyBalanceSheetTest::new().unwrap();
    let inline_run = run_over(&inline_snap, &book, &proc).unwrap();
    assert_eq!(inline_run.findings.len(), 1);
    assert_eq!(inline_run.findings[0].statistic.value, 800);
    assert!(
        inline_run.findings[0]
            .cites
            .contains(&Cite::Document(doc_oid))
    );

    // 4. Refusal controls: missing evidence, wrong unit, wrong subject,
    // conflicting unsuperseded inputs, double application to account + instrument,
    // future-effective input, stale input, late-recorded input, unauthenticated caller.
    let single_val = DeclaredValuationInput {
        valuation_id: "VAL-SINGLE".into(),
        subject: ValuationSubject::Account(equip_vid),
        entity: None,
        unit: usd,
        basis_law: ValuationBasisLaw::SignedDelta,
        applicability: ValuationApplicabilityLaw::ExactAsOf {
            effective_date: apr30,
        },
        signed_amount: 1_000,
        recorded_at: CommitSeq(20),
        authority: VId(7),
        supersedes: None,
        evidence_refs: vec![ev1],
    };

    // (a) Missing evidence
    let mut no_ev = base_sched.clone();
    no_ev.valuations = vec![DeclaredValuationInput {
        evidence_refs: Vec::new(),
        ..single_val.clone()
    }];
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &no_ev,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, .. }) if name == "evidence_refs"
    ));

    // (b) Wrong unit (EUR valuation on USD-only account 1510)
    let mut wrong_unit = base_sched.clone();
    wrong_unit.valuations = vec![DeclaredValuationInput {
        unit: eur,
        ..single_val.clone()
    }];
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &wrong_unit,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, .. }) if name == "unit"
    ));

    // (c) Wrong subject (Expense account 6000 or unknown account/instrument)
    let mut wrong_subj = base_sched.clone();
    wrong_subj.valuations = vec![DeclaredValuationInput {
        subject: ValuationSubject::Account(exp_vid),
        ..single_val.clone()
    }];
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &wrong_subj,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, .. }) if name == "subject"
    ));

    // (d) Conflicting unsuperseded valuations on the same account
    let mut conflict_same = base_sched.clone();
    conflict_same.valuations = vec![
        single_val.clone(),
        DeclaredValuationInput {
            valuation_id: "VAL-CONFLICT".into(),
            signed_amount: 2_000,
            ..single_val.clone()
        },
    ];
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &conflict_same,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, .. }) if name == "conflict"
    ));

    // (e) Double application to both account (`1510`) and instrument (`inst_vid` carried in `1510`)
    let mut double_app = base_sched.clone();
    double_app.valuations = vec![
        single_val.clone(),
        DeclaredValuationInput {
            valuation_id: "VAL-INST".into(),
            subject: ValuationSubject::Instrument {
                instrument: inst_vid,
                carrying_account: equip_vid,
            },
            signed_amount: 500,
            ..single_val.clone()
        },
    ];
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &double_app,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, message, .. })
            if name == "conflict" && message.contains("double application to both account and instrument")
    ));

    // (f) Future-effective valuation (`effective_date > as_of`)
    let mut future_eff = base_sched.clone();
    future_eff.valuations = vec![DeclaredValuationInput {
        applicability: ValuationApplicabilityLaw::ExactAsOf {
            effective_date: day(2026, 5, 1),
        },
        ..single_val.clone()
    }];
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &future_eff,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, message, .. })
            if name == "applicability" && message.contains("future-effective")
    ));

    // (g) Stale valuation (`effective_date < as_of`, no blanket re-dating)
    let mut stale_eff = base_sched.clone();
    stale_eff.valuations = vec![DeclaredValuationInput {
        applicability: ValuationApplicabilityLaw::ExactAsOf {
            effective_date: day(2026, 4, 29),
        },
        ..single_val.clone()
    }];
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &stale_eff,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, message, .. })
            if name == "applicability" && message.contains("no blanket re-dating")
    ));

    // (h) Late-recorded valuation (`recorded_at > snapshot.coordinate.known_at`)
    let mut late_rec = base_sched.clone();
    late_rec.valuations = vec![DeclaredValuationInput {
        recorded_at: CommitSeq(51),
        ..single_val
    }];
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &late_rec,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, message, .. })
            if name == "recorded_at" && message.contains("late-recorded")
    ));

    // (i) Unauthenticated caller scope (`caller_principal == VId(0)`)
    let mut unauth = base_sched;
    unauth.caller_principal = VId(0);
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &unauth,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, .. }) if name == "caller_principal"
    ));
}

/// fa-ti99 and fa-gebi: the scheduled cash-flow test judges what was open on
/// the as-of day. Version 2 let a payment dated after it relieve the payable
/// it paid without spending the cash that paid it, and netted a reversal
/// dated after it over the whole snapshot, so the accrual it reversed left
/// the folded book while the as-of schedule still named it (and the run was
/// refused).
#[cfg(test)]
#[test]
fn cash_flow_solvency_counts_obligations_open_at_the_as_of_day() {
    let apr30 = day(2026, 4, 30);
    let (mut snapshot, book, cash_vid, ap_vid, doc_oid) = test_fixture(apr30);
    let exp_vid = account_vid(book.book_id, "6000");
    let usd = book.units.lookup("USD").unwrap();
    let procedure = crate::cutoff::SolvencyCashFlowTest::ID;
    let due = |ordinal: u16, date: DateDay, amount: i128| InlineObligationTerms {
        ordinal,
        status: ObligationStatus::Contractual,
        installments: vec![ObligationInstallment {
            due_date: date,
            amount,
        }],
    };

    // Cash of 200 on Jan 2.
    snapshot.entries.push(make_posting(
        &book,
        VId(30),
        day(2026, 1, 2),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, cash_vid, Amount::new(usd, 200)),
            LegPayload::simple(Side::Credit, exp_vid, Amount::new(usd, 200)),
        ],
        Vec::new(),
        doc_oid,
    ));
    // Apr 1: two payables of 200, due May 10 and May 20.
    let legs = vec![
        LegPayload::simple(Side::Debit, exp_vid, Amount::new(usd, 400)),
        LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 200)),
        LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 200)),
    ];
    let terms = [due(1, day(2026, 5, 10), 200), due(2, day(2026, 5, 20), 200)];
    let invoice = make_posting(
        &book,
        VId(31),
        day(2026, 4, 1),
        EntryClass::ORIGINAL,
        legs.clone(),
        vec![InlineObligationTerms::to_extension_for_legs(&terms, &legs).unwrap()],
        doc_oid,
    );
    let invoice_ref = EntryRef {
        vid: invoice.vid,
        entry_digest: invoice.entry.entry_digest,
    };
    snapshot.entries.push(invoice);
    // May 10, after the as-of day: the first payable is paid from cash.
    let mut pay = LegPayload::simple(Side::Debit, ap_vid, Amount::new(usd, 200));
    pay.settles.push(Settlement {
        target: invoice_ref,
        ordinal: 1,
        amount: Amount::new(usd, 200),
    });
    snapshot.entries.push(make_posting(
        &book,
        VId(32),
        day(2026, 5, 10),
        EntryClass::ORIGINAL,
        vec![
            pay,
            LegPayload::simple(Side::Credit, cash_vid, Amount::new(usd, 200)),
        ],
        Vec::new(),
        doc_oid,
    ));

    let run = |snapshot: &Snapshot| {
        let schedule = schedule_from_inline_extensions(procedure, snapshot, apr30)
            .unwrap()
            .unwrap();
        let mut meter = Meter::new(procedure, None, None);
        evaluate_cash_flow_solvency(procedure, snapshot, &book, 30, &schedule, &mut meter)
    };
    let report = run(&snapshot).unwrap();
    let unit = &report.units[&(usd.0, None)];
    assert_eq!(unit.liquid_cash, 200);
    assert_eq!(
        unit.maturing_obligations, 400,
        "both payables were open on Apr 30"
    );
    assert_eq!(unit.shortfall, 200);
    assert_eq!(report.findings.len(), 1);

    // Apr 15: an accrual of 100 due May 15, reversed on May 2. It was open on
    // Apr 30, so it is judged there.
    let accrual_legs = vec![
        LegPayload::simple(Side::Debit, exp_vid, Amount::new(usd, 100)),
        LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 100)),
    ];
    let accrual = make_posting(
        &book,
        VId(33),
        day(2026, 4, 15),
        EntryClass::ORIGINAL,
        accrual_legs.clone(),
        vec![
            InlineObligationTerms::to_extension_for_legs(
                &[due(1, day(2026, 5, 15), 100)],
                &accrual_legs,
            )
            .unwrap(),
        ],
        doc_oid,
    );
    let reversal = make_reversal(&book, VId(34), day(2026, 5, 2), &accrual, doc_oid);
    snapshot.entries.push(accrual);
    snapshot.entries.push(reversal);
    let report = run(&snapshot).unwrap();
    let unit = &report.units[&(usd.0, None)];
    assert_eq!(unit.maturing_obligations, 500);
    assert_eq!(unit.shortfall, 300);
}

/// fa-gebi: an inline valuation posted after the as-of day did not exist on
/// it. Version 2 read every live entry, so such a valuation was extracted
/// and then refused as future-effective, failing the balance-sheet run.
#[cfg(test)]
#[test]
fn balance_sheet_reads_no_valuation_posted_after_the_as_of_day() {
    let apr30 = day(2026, 4, 30);
    let (mut snapshot, book, cash_vid, _, doc_oid) = test_fixture(apr30);
    let exp_vid = account_vid(book.book_id, "6000");
    let usd = book.units.lookup("USD").unwrap();
    let valuation = |id: &str, effective_date: DateDay| {
        InlineValuationTerms::to_extension(&[InlineValuationTerms {
            valuation_id: id.into(),
            subject: ValuationSubject::Account(cash_vid),
            entity: None,
            unit: usd,
            basis_law: ValuationBasisLaw::SignedDelta,
            applicability: ValuationApplicabilityLaw::ExactAsOf { effective_date },
            signed_amount: 10,
            supersedes: None,
        }])
        .unwrap()
    };
    for (vid, posted, id) in [
        (VId(40), apr30, "VAL-APR"),
        (VId(41), day(2026, 5, 3), "VAL-MAY"),
    ] {
        snapshot.entries.push(make_posting(
            &book,
            vid,
            posted,
            EntryClass::ORIGINAL,
            vec![
                LegPayload::simple(Side::Debit, cash_vid, Amount::new(usd, 50)),
                LegPayload::simple(Side::Credit, exp_vid, Amount::new(usd, 50)),
            ],
            vec![valuation(id, posted)],
            doc_oid,
        ));
    }
    let schedule = valuation_schedule_from_inline_extensions(
        crate::cutoff::SolvencyBalanceSheetTest::ID,
        &snapshot,
    )
    .unwrap()
    .expect("the Apr 30 valuation is inline");
    assert_eq!(schedule.as_of, apr30);
    let ids: Vec<&str> = schedule
        .valuations
        .iter()
        .map(|v| v.valuation_id.as_str())
        .collect();
    assert_eq!(ids, ["VAL-APR"]);
}

#[cfg(test)]
fn linked_commitment_fixture() -> (Snapshot, BookContext, AuthenticatedObligationSchedule) {
    let as_of = day(2026, 4, 30);
    let (mut snapshot, book, cash, payable, document) = test_fixture(as_of);
    let usd = book.units.lookup("USD").unwrap();
    let expense = account_vid(book.book_id, "6000");
    let legs = vec![
        LegPayload::simple(Side::Debit, cash, Amount::new(usd, 200)),
        LegPayload::simple(Side::Debit, expense, Amount::new(usd, 150)),
        LegPayload::simple(Side::Credit, payable, Amount::new(usd, 350)),
    ];
    let terms = InlineObligationTerms::to_extension_for_legs(
        &[InlineObligationTerms {
            ordinal: 2,
            status: ObligationStatus::Contractual,
            installments: vec![
                ObligationInstallment {
                    due_date: day(2026, 5, 10),
                    amount: 160,
                },
                ObligationInstallment {
                    due_date: day(2026, 6, 15),
                    amount: 190,
                },
            ],
        }],
        &legs,
    )
    .unwrap();
    let invoice = make_posting(
        &book,
        VId(20),
        day(2026, 4, 1),
        EntryClass::ORIGINAL,
        legs,
        vec![terms],
        document,
    );
    let target = EntryRef {
        vid: invoice.vid,
        entry_digest: invoice.entry.entry_digest,
    };
    snapshot.entries.push(invoice);
    let mut payment = LegPayload::simple(Side::Debit, payable, Amount::new(usd, 100));
    payment.settles.push(Settlement {
        target,
        ordinal: 2,
        amount: Amount::new(usd, 100),
    });
    snapshot.entries.push(make_posting(
        &book,
        VId(21),
        day(2026, 4, 20),
        EntryClass::ORIGINAL,
        vec![
            payment,
            LegPayload::simple(Side::Credit, cash, Amount::new(usd, 100)),
        ],
        Vec::new(),
        document,
    ));
    let mut schedule =
        schedule_from_inline_extensions(crate::cutoff::SolvencyCashFlowTest::ID, &snapshot, as_of)
            .unwrap()
            .unwrap();
    for (id, due_date, amount, settles_entry) in [
        ("INVOICE-MAY", day(2026, 5, 10), 60, Some((VId(20), 2))),
        ("INVOICE-JUNE", day(2026, 6, 15), 190, Some((VId(20), 2))),
        ("RENT", day(2026, 5, 20), 70, None),
    ] {
        schedule.commitments.push(DeclaredCommitment {
            commitment_id: id.into(),
            due_date,
            amount: Amount::new(usd, amount),
            entity: None,
            settles_entry,
            evidence_refs: schedule.obligations[0].evidence_refs.clone(),
        });
    }
    (snapshot, book, schedule)
}

#[cfg(test)]
#[test]
fn linked_commitments_match_remaining_installments_across_the_horizon() {
    let (snapshot, book, schedule) = linked_commitment_fixture();
    let usd = book.units.lookup("USD").unwrap();
    let procedure = crate::cutoff::SolvencyCashFlowTest::ID;
    let evaluate = |schedule: &AuthenticatedObligationSchedule, horizon_days| {
        let mut meter = Meter::new(procedure, None, None);
        evaluate_cash_flow_solvency(
            procedure,
            &snapshot,
            &book,
            horizon_days,
            schedule,
            &mut meter,
        )
    };

    // The same debt has two distinct payment commitments. May's original
    // 160 installment has 60 left after the payment; June's 190 is deferred.
    // Only the separately declared rent adds another 70 to the amount due.
    for horizon_days in [30, 60] {
        let report = evaluate(&schedule, horizon_days).unwrap();
        assert_eq!(report.units.len(), 1);
        let unit = &report.units[&(usd.0, None)];
        assert_eq!(unit.liquid_cash, 100);
        assert_eq!(unit.maturing_commitments, 70);
        let (maturing, deferred, shortfall) = if horizon_days == 30 {
            (60, 190, 30)
        } else {
            (250, 0, 220)
        };
        assert_eq!(unit.maturing_obligations, maturing);
        assert_eq!(unit.deferred_obligations, deferred);
        assert_eq!(unit.shortfall, shortfall);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].statistic.value, shortfall);
    }

    // Explicit schedules may already state the remaining amounts. Relief
    // must not be applied to May's 60 a second time.
    let mut remaining = schedule.clone();
    remaining.obligations[0].installments[0].amount = 60;
    let report = evaluate(&remaining, 30).unwrap();
    let unit = &report.units[&(usd.0, None)];
    assert_eq!(unit.maturing_obligations, 60);
    assert_eq!(unit.deferred_obligations, 190);
    assert_eq!(unit.maturing_commitments, 70);
    assert_eq!(unit.shortfall, 30);

    // An explicit schedule can split the same due date over several rows.
    // Match the aggregate remaining payment, irrespective of row order.
    for may_amounts in [[110, 50], [50, 110]] {
        let mut split = schedule.clone();
        split.obligations[0].installments = vec![
            ObligationInstallment {
                due_date: day(2026, 6, 15),
                amount: 190,
            },
            ObligationInstallment {
                due_date: day(2026, 5, 10),
                amount: may_amounts[0],
            },
            ObligationInstallment {
                due_date: day(2026, 5, 10),
                amount: may_amounts[1],
            },
        ];
        let report = evaluate(&split, 30).unwrap();
        let unit = &report.units[&(usd.0, None)];
        assert_eq!(unit.maturing_obligations, 60);
        assert_eq!(unit.deferred_obligations, 190);
        assert_eq!(unit.maturing_commitments, 70);
        assert_eq!(unit.shortfall, 30);
    }

    let mut duplicate = schedule.clone();
    let mut repeated = duplicate.commitments[0].clone();
    repeated.commitment_id = "SECOND-MAY-PAYMENT".into();
    duplicate.commitments.push(repeated);
    assert!(matches!(
        evaluate(&duplicate, 30),
        Err(LanternError::Parameter { name, message, .. })
            if name == "commitments" && message.contains("same installment")
    ));
}

#[cfg(test)]
#[test]
fn linked_commitments_refuse_unmatched_or_inconsistent_liabilities() {
    let (mut snapshot, book, schedule) = linked_commitment_fixture();
    let usd = book.units.lookup("USD").unwrap();
    let eur = book.units.lookup("EUR").unwrap();
    let procedure = crate::cutoff::SolvencyCashFlowTest::ID;
    let evaluate = |snapshot: &Snapshot, schedule: &AuthenticatedObligationSchedule| {
        let mut meter = Meter::new(procedure, None, None);
        evaluate_cash_flow_solvency(procedure, snapshot, &book, 30, schedule, &mut meter)
    };
    let mut cases = Vec::new();
    let mut wrong_unit = schedule.clone();
    wrong_unit.commitments[0].amount = Amount::new(eur, 60);
    cases.push(("wrong unit", wrong_unit, "unit/entity"));
    let mut wrong_entity = schedule.clone();
    wrong_entity.commitments[0].entity = Some(VId(70));
    cases.push(("wrong entity", wrong_entity, "unit/entity"));
    for amount in [59, 61, 160] {
        let mut wrong_amount = schedule.clone();
        wrong_amount.commitments[0].amount = Amount::new(usd, amount);
        cases.push((
            "wrong remaining amount",
            wrong_amount,
            "does not equal remaining",
        ));
    }
    for due_date in [day(2026, 4, 15), day(2026, 5, 11), day(2026, 6, 16)] {
        let mut wrong_date = schedule.clone();
        wrong_date.commitments[0].due_date = due_date;
        cases.push((
            "wrong due date",
            wrong_date,
            "no remaining contractual installment",
        ));
    }
    // Moving June's payment into the May horizon must not make the newly
    // declared outflow disappear behind the still-deferred liability.
    let mut accelerated = schedule.clone();
    accelerated.commitments[1].due_date = day(2026, 5, 15);
    cases.push((
        "accelerated deferred payment",
        accelerated,
        "no remaining contractual installment",
    ));
    for target in [(VId(999), 2), (VId(20), 1)] {
        let mut unmatched = schedule.clone();
        unmatched.commitments[0].settles_entry = Some(target);
        cases.push((
            "unknown entry or wrong ordinal",
            unmatched,
            "unknown or unscheduled",
        ));
    }
    let mut disputed = schedule.clone();
    disputed.obligations[0].status = ObligationStatus::Disputed { reason_code: 1 };
    disputed.obligations[0].installments.clear();
    cases.push(("disputed liability", disputed, "non-contractual"));
    // Validate a repeated target before deciding that its payment was already
    // represented: a conflicting second amount is not a harmless duplicate.
    let mut conflict = schedule.clone();
    let mut conflicting = conflict.commitments[0].clone();
    conflicting.commitment_id = "CONFLICTING-MAY-PAYMENT".into();
    conflicting.amount = Amount::new(usd, 61);
    conflict.commitments.push(conflicting);
    cases.push((
        "conflicting duplicate",
        conflict,
        "does not equal remaining",
    ));

    for (case, invalid, expected) in cases {
        match evaluate(&snapshot, &invalid) {
            Err(LanternError::Parameter { name, message, .. }) => {
                assert_eq!(name, "commitments", "{case}: {message}");
                assert!(message.contains(expected), "{case}: {message}");
            }
            other => panic!("{case} must refuse the linked commitment: {other:?}"),
        }
    }

    // A fully paid liability remains a known scheduled leg, but there is no
    // outstanding installment that a new commitment can safely duplicate.
    let invoice = snapshot
        .entries
        .iter()
        .find(|entry| entry.vid == VId(20))
        .unwrap();
    let payable = schedule.obligations[0].account;
    let cash = account_vid(book.book_id, "1000");
    let document = schedule.obligations[0].evidence_refs[0].document_oid;
    let mut final_payment = LegPayload::simple(Side::Debit, payable, Amount::new(usd, 250));
    final_payment.settles.push(Settlement {
        target: EntryRef {
            vid: invoice.vid,
            entry_digest: invoice.entry.entry_digest,
        },
        ordinal: 2,
        amount: Amount::new(usd, 250),
    });
    snapshot.entries.push(make_posting(
        &book,
        VId(22),
        day(2026, 4, 29),
        EntryClass::ORIGINAL,
        vec![
            final_payment,
            LegPayload::simple(Side::Credit, cash, Amount::new(usd, 250)),
        ],
        Vec::new(),
        document,
    ));
    assert!(matches!(
        evaluate(&snapshot, &schedule),
        Err(LanternError::Parameter { name, message, .. })
            if name == "commitments" && message.contains("no remaining contractual installment")
    ));
}

/// Acceptance test for `fa-r8zg.3`: exact min-plus liquidity envelope under
/// `ConservativeOutflowsFirst` vs `EndOfDayNet`, mid-horizon credit-line ceiling
/// expiry, covenant minimum-cash floor breach, and empty-schedule edge case.
#[test]
fn cash_flow_solvency_min_plus_envelope() {
    let d0 = day(2026, 5, 1);
    let d5 = day(2026, 5, 6);
    let d10 = day(2026, 5, 11);
    let d20 = day(2026, 5, 21);
    let d30 = day(2026, 5, 31);
    let ob_a = Oid([0x11; 32]);
    let ob_b = Oid([0x22; 32]);
    let inf_a = Oid([0x33; 32]);
    let line_id = Oid([0x44; 32]);
    let cov_id = Oid([0x55; 32]);

    // 1. Same-day ordering: opening cash 100, Day 5 outflow 500 AND Day 5 inflow 600.
    // Under ConservativeOutflowsFirst, intraday headroom hits -400 on Day 5 (breach!).
    // Under EndOfDayNet, Day 5 closes at +200 (solvent!).
    let outflows = vec![ScheduledCashOutflow {
        obligation_oid: ob_a,
        due_date: d5,
        amount_mantissa: 500,
    }];
    let inflows = vec![ScheduledCashInflow {
        inflow_oid: inf_a,
        due_date: d5,
        amount_mantissa: 600,
    }];
    let conservative = evaluate_liquidity_envelope(
        "solvency.cash_flow_test",
        d0,
        d30,
        SameDayOrder::ConservativeOutflowsFirst,
        100,
        &outflows,
        &inflows,
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(conservative.first_breach_date, Some(d5));
    assert_eq!(conservative.peak_deficit_mantissa, 400);
    assert_eq!(conservative.min_headroom_mantissa, -400);
    assert_eq!(conservative.triggering_obligation_oid, Some(ob_a));
    assert!(
        conservative
            .canonical_bytes()
            .unwrap()
            .starts_with(LIQUIDITY_ENVELOPE_FORMAT)
    );

    let eod = evaluate_liquidity_envelope(
        "solvency.cash_flow_test",
        d0,
        d30,
        SameDayOrder::EndOfDayNet,
        100,
        &outflows,
        &inflows,
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(eod.first_breach_date, None);
    assert_eq!(eod.peak_deficit_mantissa, 0);
    assert_eq!(eod.min_headroom_mantissa, 100);

    // 2. Credit-line ceiling expires mid-horizon on Day 10 (after Day 5 draw keeps it solvent),
    // causing an immediate breach on Day 11 when the 500 facility expires while cash is -200!
    let credit = vec![CreditLineFacility {
        facility_oid: line_id,
        ceiling_mantissa: 500,
        available_from: d0,
        expires_on: d10,
    }];
    let expiry_env = evaluate_liquidity_envelope(
        "solvency.cash_flow_test",
        d0,
        d30,
        SameDayOrder::ConservativeOutflowsFirst,
        300,
        &[ScheduledCashOutflow {
            obligation_oid: ob_a,
            due_date: d5,
            amount_mantissa: 500,
        }],
        &[ScheduledCashInflow {
            inflow_oid: inf_a,
            due_date: d20,
            amount_mantissa: 1_000,
        }],
        &credit,
        &[],
    )
    .unwrap();
    let d11 = day(2026, 5, 12);
    assert_eq!(expiry_env.first_breach_date, Some(d11));
    assert_eq!(expiry_env.peak_deficit_mantissa, 200);

    // 3. Covenant minimum-cash floor (250) breached on Day 5 by second obligation ob_b.
    let cov = vec![CovenantFloor {
        covenant_oid: cov_id,
        min_cash_mantissa: 250,
        effective_from: d0,
        effective_through: d30,
    }];
    let cov_env = evaluate_liquidity_envelope(
        "solvency.cash_flow_test",
        d0,
        d30,
        SameDayOrder::ConservativeOutflowsFirst,
        500,
        &[
            ScheduledCashOutflow {
                obligation_oid: ob_a,
                due_date: d5,
                amount_mantissa: 200, // leaves 300 >= 250 ok
            },
            ScheduledCashOutflow {
                obligation_oid: ob_b,
                due_date: d5,
                amount_mantissa: 100, // leaves 200 < 250 -> triggers breach!
            },
        ],
        &[],
        &[],
        &cov,
    )
    .unwrap();
    assert_eq!(cov_env.first_breach_date, Some(d5));
    assert_eq!(cov_env.peak_deficit_mantissa, 50);
    assert_eq!(cov_env.triggering_obligation_oid, Some(ob_b));

    // 4. Empty-schedule edge case: stays solvent with headroom == initial_cash.
    let empty = evaluate_liquidity_envelope(
        "solvency.cash_flow_test",
        d0,
        d30,
        SameDayOrder::ConservativeOutflowsFirst,
        750,
        &[],
        &[],
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(empty.first_breach_date, None);
    assert_eq!(empty.peak_deficit_mantissa, 0);
    assert_eq!(empty.min_headroom_mantissa, 750);
    assert_eq!(empty.points.len(), 1);
}
