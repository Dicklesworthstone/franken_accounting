//! Exact discrete min-plus (tropical) liquidity envelope over `[as_of, horizon_end]`
//! (`fa-r8zg.3`).

use std::collections::{BTreeMap, BTreeSet};

use fa_model::{EncodeError, Oid, Writer};
use fa_time::DateDay;
use fgdb_crypto::Hasher;

use super::LIQUIDITY_ENVELOPE_FORMAT;
use crate::LanternError;
use crate::amount::{amount_difference, amount_negated, amount_sum};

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
    /// The payment that crossed zero. Absent if headroom was already
    /// negative before the first payment, e.g. after a facility expired.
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
    let mut obligations = BTreeSet::new();
    for o in outflows {
        if o.amount_mantissa <= 0 {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "outflows".into(),
                message: "scheduled outflow amount must be strictly positive".into(),
            });
        }
        if o.due_date <= horizon_end {
            if !obligations.insert(o.obligation_oid) {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "outflows".into(),
                    message: format!("duplicate installment {:?}", o.obligation_oid),
                });
            }
            norm_outflows.push(o.clone());
        }
    }
    norm_outflows.sort_by_key(|o| (o.due_date.max(as_of), o.obligation_oid));

    let mut norm_inflows: Vec<ScheduledCashInflow> = Vec::with_capacity(inflows.len());
    let mut receipts = BTreeSet::new();
    for i in inflows {
        if i.amount_mantissa <= 0 {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "inflows".into(),
                message: "scheduled inflow amount must be strictly positive".into(),
            });
        }
        if i.due_date >= as_of && i.due_date <= horizon_end {
            if !receipts.insert(i.inflow_oid) {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "inflows".into(),
                    message: format!("duplicate receipt {:?}", i.inflow_oid),
                });
            }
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
    // Availability is inclusive. A renewed facility can resume on the
    // following day, but must never contribute twice on the same day.
    let mut expires = BTreeMap::new();
    for c in &norm_lines {
        if let Some(last) = expires.insert(c.facility_oid, c.expires_on)
            && last >= c.available_from
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "credit_lines".into(),
                message: format!("overlapping availability for facility {:?}", c.facility_oid),
            });
        }
    }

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
                    if worst >= 0 && h < 0 {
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
                    // The post-payment deficit must fit inside this payment.
                    // Avoid forming a possibly overflowing pre-payment sum.
                    if h < 0 && h.unsigned_abs() <= o.amount_mantissa.unsigned_abs() {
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
