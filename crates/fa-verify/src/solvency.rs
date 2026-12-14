//! Pure-`std` offline replay and tamper verification for cash-flow solvency
//! min-plus liquidity envelopes (`fa-r8zg.3`, `allowlist = []`).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use crate::blake3::hash_parts;
use crate::codec::{DecodeError, Reader, Writer};

pub const LIQUIDITY_ENVELOPE_FORMAT: &[u8] = b"fa:cash-flow-liquidity-envelope:v1";

const MAX_ITEMS: usize = 65_536;

/// Structured offline cash-flow solvency verification failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolvencyVerifyError {
    pub predicate: &'static str,
    pub message: String,
}

impl fmt::Display for SolvencyVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.predicate, self.message)
    }
}

impl core::error::Error for SolvencyVerifyError {}

impl From<DecodeError> for SolvencyVerifyError {
    fn from(err: DecodeError) -> Self {
        Self {
            predicate: "solvency_decode",
            message: err.to_string(),
        }
    }
}

fn fail(predicate: &'static str, message: impl Into<String>) -> SolvencyVerifyError {
    SolvencyVerifyError {
        predicate,
        message: message.into(),
    }
}

fn add(a: i128, b: i128, what: &'static str) -> Result<i128, SolvencyVerifyError> {
    a.checked_add(b)
        .ok_or_else(|| fail("solvency_arithmetic", format!("{what} overflow")))
}

fn sub(a: i128, b: i128, what: &'static str) -> Result<i128, SolvencyVerifyError> {
    a.checked_sub(b)
        .ok_or_else(|| fail("solvency_arithmetic", format!("{what} overflow")))
}

// Observed minus pinned daily headroom, holding the other inputs fixed.
// This is a local effect, not a change in the minimum over the entire horizon.
fn headroom_effect(from: i32, through: i32, delta: i128) -> String {
    if from > through {
        return "headroom_delta=0".into();
    }
    format!("headroom_delta={delta} headroom_from_day={from} headroom_through_day={through}")
}

fn hex32(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SameDayOrder {
    ConservativeOutflowsFirst,
    EndOfDayNet,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeOutflow {
    pub obligation_oid: [u8; 32],
    pub due_date: i32,
    pub amount_mantissa: i128,
}

impl EnvelopeOutflow {
    fn check_maturity(
        &self,
        pinned_due: i32,
        as_of: i32,
        horizon_end: i32,
    ) -> Result<(), SolvencyVerifyError> {
        let due = self.due_date;
        if pinned_due == due {
            return Ok(());
        }
        // Both paths pay arrears on the opening day. From the later payment
        // onward the two balances agree. Only distinct days reach this point.
        let from = as_of.max(due.min(pinned_due));
        let through = horizon_end.min(due.max(pinned_due) - 1);
        let delta = if due < pinned_due {
            sub(0, self.amount_mantissa, "earlier maturity headroom")?
        } else {
            self.amount_mantissa
        };
        Err(fail(
            "solvency_maturity_tamper",
            format!(
                "obligation_oid={} due_date mismatch: expected_due_date={pinned_due} observed_due_date={due} {}",
                hex32(&self.obligation_oid),
                headroom_effect(from, through, delta)
            ),
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeInflow {
    pub inflow_oid: [u8; 32],
    pub due_date: i32,
    pub amount_mantissa: i128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeCreditLine {
    pub facility_oid: [u8; 32],
    pub ceiling_mantissa: i128,
    pub available_from: i32,
    pub expires_on: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeCovenant {
    pub covenant_oid: [u8; 32],
    pub min_cash_mantissa: i128,
    pub effective_from: i32,
    pub effective_through: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedLiquidityPoint {
    pub day: i32,
    pub opening_cash: i128,
    pub outflows: i128,
    pub inflows: i128,
    pub closing_cash: i128,
    pub credit_ceiling: i128,
    pub covenant_floor: i128,
    pub min_headroom: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedLiquidityEnvelope {
    pub as_of: i32,
    pub horizon_end: i32,
    pub ordering: SameDayOrder,
    pub initial_cash: i128,
    pub first_breach_date: Option<i32>,
    pub min_headroom_mantissa: i128,
    pub peak_deficit_mantissa: i128,
    pub triggering_obligation_oid: Option<[u8; 32]>,
    pub points: Vec<VerifiedLiquidityPoint>,
    pub certificate_digest: [u8; 32],
}

/// Optional caller-pinned expectation for independent offline verification.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SolvencyEnvelopeExpectation {
    pub expected_certificate_digest: Option<[u8; 32]>,
    /// Optional map of expected `(obligation_oid -> due_date)` to detect
    /// maturity-date tampering even if the producer re-signed a perturbed bundle.
    pub pinned_obligation_due_dates: BTreeMap<[u8; 32], i32>,
    /// Optional map of expected `(facility_oid -> ceiling_mantissa)`.
    pub pinned_credit_ceilings: BTreeMap<[u8; 32], i128>,
}

/// Independently decode, recompute, and verify a canonical min-plus cash-flow
/// liquidity envelope (`fa:cash-flow-liquidity-envelope:v1`) offline using pure `std`.
pub fn verify_cash_flow_liquidity_envelope(
    bytes: &[u8],
    expectation: &SolvencyEnvelopeExpectation,
) -> Result<VerifiedLiquidityEnvelope, SolvencyVerifyError> {
    let mut r = Reader::new(bytes);
    let prefix = r.fixed::<{ LIQUIDITY_ENVELOPE_FORMAT.len() }>("envelope.format")?;
    if prefix.as_slice() != LIQUIDITY_ENVELOPE_FORMAT {
        return Err(fail(
            "solvency_format",
            "unexpected cash-flow liquidity envelope wire header",
        ));
    }
    let as_of = r.i32("envelope.as_of")?;
    let horizon_end = r.i32("envelope.horizon_end")?;
    if horizon_end < as_of {
        return Err(fail(
            "solvency_horizon",
            format!("horizon_end {horizon_end} precedes as_of {as_of}"),
        ));
    }
    let ordering_tag = r.u8("envelope.ordering")?;
    let ordering = match ordering_tag {
        1 => SameDayOrder::ConservativeOutflowsFirst,
        2 => SameDayOrder::EndOfDayNet,
        other => {
            return Err(fail(
                "solvency_ordering",
                format!("unknown same-day ordering tag {other}"),
            ));
        }
    };
    let initial_cash = r.i128("envelope.initial_cash")?;

    let outflow_count = r.count(MAX_ITEMS, 52, "envelope.outflows")?;
    let mut outflows = Vec::with_capacity(outflow_count);
    let mut seen_obligations = BTreeSet::new();
    for _ in 0..outflow_count {
        let obligation_oid = r.fixed::<32>("envelope.outflow.oid")?;
        let due_date = r.i32("envelope.outflow.due_date")?;
        let amount_mantissa = r.i128("envelope.outflow.amount")?;
        if amount_mantissa <= 0 {
            return Err(fail(
                "solvency_outflow",
                format!(
                    "obligation_oid={} has non-positive amount",
                    hex32(&obligation_oid)
                ),
            ));
        }
        let outflow = EnvelopeOutflow {
            obligation_oid,
            due_date,
            amount_mantissa,
        };
        if let Some(&pinned_due) = expectation.pinned_obligation_due_dates.get(&obligation_oid) {
            outflow.check_maturity(pinned_due, as_of, horizon_end)?;
        }
        if !seen_obligations.insert(obligation_oid) {
            return Err(fail(
                "solvency_outflow",
                format!("duplicate obligation_oid={}", hex32(&obligation_oid)),
            ));
        }
        outflows.push(outflow);
    }
    for (&oid, &pinned_due) in &expectation.pinned_obligation_due_dates {
        if pinned_due <= horizon_end && !seen_obligations.contains(&oid) {
            return Err(fail(
                "solvency_maturity_tamper",
                format!(
                    "pinned obligation_oid={} (due_date={pinned_due}) omitted from liquidity envelope",
                    hex32(&oid)
                ),
            ));
        }
    }

    let inflow_count = r.count(MAX_ITEMS, 52, "envelope.inflows")?;
    let mut inflows = Vec::with_capacity(inflow_count);
    let mut seen_inflows = BTreeSet::new();
    for _ in 0..inflow_count {
        let inflow_oid = r.fixed::<32>("envelope.inflow.oid")?;
        let due_date = r.i32("envelope.inflow.due_date")?;
        let amount_mantissa = r.i128("envelope.inflow.amount")?;
        if amount_mantissa <= 0 {
            return Err(fail("solvency_inflow", "scheduled inflow must be positive"));
        }
        if !seen_inflows.insert(inflow_oid) {
            return Err(fail(
                "solvency_inflow",
                format!("duplicate inflow_oid={}", hex32(&inflow_oid)),
            ));
        }
        inflows.push(EnvelopeInflow {
            inflow_oid,
            due_date,
            amount_mantissa,
        });
    }

    let line_count = r.count(MAX_ITEMS, 56, "envelope.credit_lines")?;
    let mut credit_lines = Vec::with_capacity(line_count);
    let mut facility_expiries = BTreeMap::new();
    for _ in 0..line_count {
        let facility_oid = r.fixed::<32>("envelope.credit_line.oid")?;
        let ceiling_mantissa = r.i128("envelope.credit_line.ceiling")?;
        let available_from = r.i32("envelope.credit_line.available_from")?;
        let expires_on = r.i32("envelope.credit_line.expires_on")?;
        if ceiling_mantissa < 0 || available_from > expires_on {
            return Err(fail(
                "solvency_credit_line",
                "invalid credit line window or ceiling",
            ));
        }
        if let Some(&pinned_ceiling) = expectation.pinned_credit_ceilings.get(&facility_oid)
            && pinned_ceiling != ceiling_mantissa
        {
            let delta = sub(ceiling_mantissa, pinned_ceiling, "credit ceiling delta")?;
            return Err(fail(
                "solvency_credit_ceiling_tamper",
                format!(
                    "facility_oid={} ceiling mismatch: expected={pinned_ceiling} observed={ceiling_mantissa} {}",
                    hex32(&facility_oid),
                    headroom_effect(
                        as_of.max(available_from),
                        horizon_end.min(expires_on),
                        delta
                    )
                ),
            ));
        }
        // The wire order below requires nondecreasing start dates.
        if let Some(previous_end) = facility_expiries.insert(facility_oid, expires_on)
            && previous_end >= available_from
        {
            return Err(fail(
                "solvency_credit_line",
                format!(
                    "overlapping availability for facility_oid={}",
                    hex32(&facility_oid)
                ),
            ));
        }
        credit_lines.push(EnvelopeCreditLine {
            facility_oid,
            ceiling_mantissa,
            available_from,
            expires_on,
        });
    }
    for (&oid, &pinned_ceiling) in &expectation.pinned_credit_ceilings {
        if !facility_expiries.contains_key(&oid) {
            return Err(fail(
                "solvency_credit_ceiling_tamper",
                format!(
                    "pinned facility_oid={} (ceiling={pinned_ceiling}) omitted from liquidity envelope",
                    hex32(&oid)
                ),
            ));
        }
    }

    let cov_count = r.count(MAX_ITEMS, 56, "envelope.covenants")?;
    let mut covenants = Vec::with_capacity(cov_count);
    for _ in 0..cov_count {
        let covenant_oid = r.fixed::<32>("envelope.covenant.oid")?;
        let min_cash_mantissa = r.i128("envelope.covenant.min_cash")?;
        let effective_from = r.i32("envelope.covenant.effective_from")?;
        let effective_through = r.i32("envelope.covenant.effective_through")?;
        if min_cash_mantissa < 0 || effective_from > effective_through {
            return Err(fail(
                "solvency_covenant",
                "invalid covenant floor or validity window",
            ));
        }
        covenants.push(EnvelopeCovenant {
            covenant_oid,
            min_cash_mantissa,
            effective_from,
            effective_through,
        });
    }

    let claimed_breach_date = if r.present("envelope.has_breach")? {
        Some(r.i32("envelope.first_breach_date")?)
    } else {
        None
    };
    let claimed_min_headroom = r.i128("envelope.min_headroom")?;
    let claimed_peak_deficit = r.i128("envelope.peak_deficit")?;
    let claimed_trigger = if r.present("envelope.has_trigger")? {
        Some(r.fixed::<32>("envelope.trigger_oid")?)
    } else {
        None
    };

    let point_count = r.count(MAX_ITEMS, 116, "envelope.points")?;
    let mut claimed_points = Vec::with_capacity(point_count);
    for _ in 0..point_count {
        claimed_points.push(VerifiedLiquidityPoint {
            day: r.i32("envelope.point.day")?,
            opening_cash: r.i128("envelope.point.opening_cash")?,
            outflows: r.i128("envelope.point.outflows")?,
            inflows: r.i128("envelope.point.inflows")?,
            closing_cash: r.i128("envelope.point.closing_cash")?,
            credit_ceiling: r.i128("envelope.point.credit_ceiling")?,
            covenant_floor: r.i128("envelope.point.covenant_floor")?,
            min_headroom: r.i128("envelope.point.min_headroom")?,
        });
    }
    let claimed_digest = r.fixed::<32>("envelope.certificate_digest")?;
    r.finish("cash-flow liquidity envelope")?;

    // Independently replay the min-plus trajectory from scratch and enforce canonical wire ordering.
    if !outflows.is_sorted_by_key(|o| (o.due_date.max(as_of), o.obligation_oid))
        || outflows.iter().any(|o| o.due_date > horizon_end)
    {
        return Err(fail(
            "solvency_canonical_order",
            "outflows must be canonically ordered and within horizon_end",
        ));
    }
    if !inflows.is_sorted_by_key(|i| (i.due_date, i.inflow_oid))
        || inflows
            .iter()
            .any(|i| i.due_date < as_of || i.due_date > horizon_end)
    {
        return Err(fail(
            "solvency_canonical_order",
            "inflows must be canonically ordered and inside [as_of, horizon_end]",
        ));
    }
    if !credit_lines.is_sorted_by_key(|c| (c.available_from, c.expires_on, c.facility_oid)) {
        return Err(fail(
            "solvency_canonical_order",
            "credit_lines must be canonically ordered",
        ));
    }
    if !covenants.is_sorted_by_key(|f| (f.effective_from, f.effective_through, f.covenant_oid)) {
        return Err(fail(
            "solvency_canonical_order",
            "covenants must be canonically ordered",
        ));
    }

    let replayed = replay(
        as_of,
        horizon_end,
        ordering,
        initial_cash,
        &outflows,
        &inflows,
        &credit_lines,
        &covenants,
    )?;
    let VerifiedLiquidityEnvelope {
        first_breach_date,
        min_headroom_mantissa,
        peak_deficit_mantissa,
        triggering_obligation_oid,
        certificate_digest: recomputed_digest,
        ..
    } = replayed;
    if claimed_breach_date != first_breach_date
        || claimed_min_headroom != min_headroom_mantissa
        || claimed_peak_deficit != peak_deficit_mantissa
        || claimed_trigger != triggering_obligation_oid
        || claimed_points != replayed.points
    {
        let headroom_delta = sub(
            claimed_min_headroom,
            min_headroom_mantissa,
            "headroom delta",
        )?;
        return Err(fail(
            "solvency_envelope_recomputation",
            format!(
                "replayed liquidity envelope disagrees with claimed summary: expected_breach={first_breach_date:?} observed_breach={claimed_breach_date:?} expected_min_headroom={min_headroom_mantissa} observed_min_headroom={claimed_min_headroom} headroom_delta={headroom_delta} trigger_oid={}",
                triggering_obligation_oid
                    .map(|o| hex32(&o))
                    .unwrap_or_else(|| "none".into())
            ),
        ));
    }
    if recomputed_digest != claimed_digest {
        return Err(fail(
            "solvency_certificate_digest",
            format!(
                "certificate_digest mismatch: recomputed={} claimed={}",
                hex32(&recomputed_digest),
                hex32(&claimed_digest)
            ),
        ));
    }
    if let Some(expected) = expectation.expected_certificate_digest
        && recomputed_digest != expected
    {
        return Err(fail(
            "solvency_expected_digest",
            format!(
                "expected certificate_digest={} observed={}",
                hex32(&expected),
                hex32(&recomputed_digest)
            ),
        ));
    }
    Ok(replayed)
}

/// Journal coordinates are reconstructed only for source-backed reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedScheduledLiquidity {
    pub envelope: VerifiedLiquidityEnvelope,
    /// Unpaid installments selected by the signed horizon, including funded ones.
    pub outflows: Vec<EnvelopeOutflow>,
    /// Original entry, leg, contractual due day and amount after relief.
    pub triggering_installment: Option<(u128, u16, i32, i128)>,
}

/// Envelopes by native unit and optional legal entity in a scheduled report.
pub type VerifiedLiquidityEnvelopes = BTreeMap<(u32, Option<u128>), VerifiedScheduledLiquidity>;

/// The journal identity survives partial relief. Arrears retain their original day.
pub(crate) fn installment_oid(entry: u128, ordinal: u16, due: i32) -> [u8; 32] {
    hash_parts(
        b"fa:solvency-obligation-oid:v1",
        &[
            &entry.to_le_bytes(),
            &ordinal.to_le_bytes(),
            &due.to_le_bytes(),
        ],
    )
}

#[derive(Clone, Copy)]
pub(crate) struct InstallmentExpectation {
    pub unit: u32,
    pub entity: Option<u128>,
    pub unpaid: i128,
}

#[derive(Clone, Copy)]
pub(crate) struct ReportMaturityPin {
    pub day: i32,
    pub installment: Option<InstallmentExpectation>,
}

/// A report pin asserts membership as well as the original contractual date.
/// Never match a missing installment to a different entry, scope or due day.
pub(crate) fn check_report_maturities(
    scopes: Option<&VerifiedLiquidityEnvelopes>,
    pins: &BTreeMap<[u8; 32], ReportMaturityPin>,
) -> Result<(), SolvencyVerifyError> {
    let mut matched = BTreeSet::new();
    for (&(unit, entity), scope) in scopes.into_iter().flatten() {
        for outflow in &scope.outflows {
            let oid = outflow.obligation_oid;
            if let Some(pin) = pins.get(&oid) {
                if !matched.insert(oid) {
                    return Err(fail(
                        "solvency_maturity_tamper",
                        format!("ambiguous obligation_oid={} in report", hex32(&oid)),
                    ));
                }
                let envelope = &scope.envelope;
                outflow.check_maturity(pin.day, envelope.as_of, envelope.horizon_end)?;
                let Some(expected) = pin.installment else {
                    continue;
                };
                if (unit, entity) != (expected.unit, expected.entity) {
                    let show = |id: Option<u128>| {
                        id.map_or_else(|| "-".to_string(), |id| format!("{id:032x}"))
                    };
                    return Err(fail(
                        "solvency_installment_scope",
                        format!(
                            "obligation_oid={} expected_unit={} expected_entity={} observed_unit={unit} observed_entity={}",
                            hex32(&oid),
                            expected.unit,
                            show(expected.entity),
                            show(entity),
                        ),
                    ));
                }
                let observed = outflow.amount_mantissa;
                if observed != expected.unpaid {
                    // A larger payment lowers observed headroom from the day
                    // of payment through the horizon, including opening arrears.
                    let delta = sub(expected.unpaid, observed, "unpaid installment delta")?;
                    return Err(fail(
                        "solvency_installment_amount",
                        format!(
                            "obligation_oid={} expected_unpaid={} observed_unpaid={observed} {}",
                            hex32(&oid),
                            expected.unpaid,
                            headroom_effect(
                                pin.day.max(envelope.as_of),
                                envelope.horizon_end,
                                delta
                            )
                        ),
                    ));
                }
            }
        }
    }
    for (oid, pin) in pins {
        if !matched.contains(oid) {
            let day = pin.day;
            return Err(fail(
                "solvency_maturity_tamper",
                format!(
                    "pinned obligation_oid={} (due_date={day}) absent from the report's selected unpaid installments",
                    hex32(oid)
                ),
            ));
        }
    }
    Ok(())
}

/// Both wire verification and journal replay supply canonical, validated inputs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn replay(
    as_of: i32,
    horizon_end: i32,
    ordering: SameDayOrder,
    initial_cash: i128,
    outflows: &[EnvelopeOutflow],
    inflows: &[EnvelopeInflow],
    credit_lines: &[EnvelopeCreditLine],
    covenants: &[EnvelopeCovenant],
) -> Result<VerifiedLiquidityEnvelope, SolvencyVerifyError> {
    let mut event_days = BTreeSet::new();
    event_days.insert(as_of);
    for o in outflows {
        if o.due_date <= horizon_end {
            event_days.insert(o.due_date.max(as_of));
        }
    }
    for i in inflows {
        if i.due_date >= as_of && i.due_date <= horizon_end {
            event_days.insert(i.due_date);
        }
    }
    for c in credit_lines {
        if c.available_from >= as_of && c.available_from <= horizon_end {
            event_days.insert(c.available_from);
        }
        if let Some(after) = c.expires_on.checked_add(1)
            && after > as_of
            && after <= horizon_end
        {
            event_days.insert(after);
        }
    }
    for f in covenants {
        if f.effective_from >= as_of && f.effective_from <= horizon_end {
            event_days.insert(f.effective_from);
        }
        if let Some(after) = f.effective_through.checked_add(1)
            && after > as_of
            && after <= horizon_end
        {
            event_days.insert(after);
        }
    }

    let mut outflows_by_day: BTreeMap<i32, Vec<EnvelopeOutflow>> = BTreeMap::new();
    for &o in outflows {
        if o.due_date <= horizon_end {
            outflows_by_day
                .entry(o.due_date.max(as_of))
                .or_default()
                .push(o);
        }
    }
    let mut inflows_by_day: BTreeMap<i32, i128> = BTreeMap::new();
    for &i in inflows {
        if i.due_date >= as_of && i.due_date <= horizon_end {
            let slot = inflows_by_day.entry(i.due_date).or_default();
            *slot = add(*slot, i.amount_mantissa, "daily inflows")?;
        }
    }

    let mut cash = initial_cash;
    let mut replayed_points = Vec::with_capacity(event_days.len());
    let mut first_breach_date: Option<i32> = None;
    let mut triggering_obligation_oid: Option<[u8; 32]> = None;
    let mut min_headroom_mantissa = i128::MAX;

    for day in event_days {
        let opening_cash = cash;
        let mut credit_ceiling = 0i128;
        for c in credit_lines {
            if c.available_from <= day && day <= c.expires_on {
                credit_ceiling = add(credit_ceiling, c.ceiling_mantissa, "credit ceiling")?;
            }
        }
        let mut covenant_floor = 0i128;
        for f in covenants {
            if f.effective_from <= day && day <= f.effective_through {
                covenant_floor = covenant_floor.max(f.min_cash_mantissa);
            }
        }
        let day_outflows = outflows_by_day.get(&day).map(Vec::as_slice).unwrap_or(&[]);
        let mut outflow_total = 0i128;
        for o in day_outflows {
            outflow_total = add(outflow_total, o.amount_mantissa, "daily outflows")?;
        }
        let inflow_total = inflows_by_day.get(&day).copied().unwrap_or(0);

        let headroom_of = |c: i128| -> Result<i128, SolvencyVerifyError> {
            sub(
                add(c, credit_ceiling, "cash+credit")?,
                covenant_floor,
                "headroom",
            )
        };

        let mut day_trigger: Option<[u8; 32]> = None;
        let min_headroom = match ordering {
            SameDayOrder::ConservativeOutflowsFirst => {
                let mut running = opening_cash;
                let mut worst = headroom_of(running)?;
                for o in day_outflows {
                    running = sub(running, o.amount_mantissa, "outflow step")?;
                    let h = headroom_of(running)?;
                    if h < 0 && add(h, o.amount_mantissa, "pre-payment headroom")? >= 0 {
                        day_trigger = Some(o.obligation_oid);
                    }
                    worst = worst.min(h);
                }
                let closing = add(running, inflow_total, "closing cash")?;
                let eod_h = headroom_of(closing)?;
                cash = closing;
                worst.min(eod_h)
            }
            SameDayOrder::EndOfDayNet => {
                let mut running = add(opening_cash, inflow_total, "inflow step")?;
                for o in day_outflows {
                    running = sub(running, o.amount_mantissa, "net outflow")?;
                    let h = headroom_of(running)?;
                    if h < 0 && add(h, o.amount_mantissa, "pre-payment headroom")? >= 0 {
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
        replayed_points.push(VerifiedLiquidityPoint {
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
        min_headroom_mantissa
            .checked_neg()
            .ok_or_else(|| fail("solvency_arithmetic", "peak deficit negation overflow"))?
    } else {
        0
    };

    // Recompute exact canonical BLAKE3 certificate digest.
    let ordering_tag = match ordering {
        SameDayOrder::ConservativeOutflowsFirst => 1,
        SameDayOrder::EndOfDayNet => 2,
    };
    let mut w = Writer::default();
    w.i32(as_of)
        .i32(horizon_end)
        .u8(ordering_tag)
        .i128(initial_cash)
        .count(outflows.len());
    for o in outflows {
        w.fixed(&o.obligation_oid)
            .i32(o.due_date)
            .i128(o.amount_mantissa);
    }
    w.count(inflows.len());
    for i in inflows {
        w.fixed(&i.inflow_oid)
            .i32(i.due_date)
            .i128(i.amount_mantissa);
    }
    w.count(credit_lines.len());
    for c in credit_lines {
        w.fixed(&c.facility_oid)
            .i128(c.ceiling_mantissa)
            .i32(c.available_from)
            .i32(c.expires_on);
    }
    w.count(covenants.len());
    for f in covenants {
        w.fixed(&f.covenant_oid)
            .i128(f.min_cash_mantissa)
            .i32(f.effective_from)
            .i32(f.effective_through);
    }
    match first_breach_date {
        Some(d) => {
            w.u8(1).i32(d);
        }
        None => {
            w.u8(0);
        }
    }
    w.i128(min_headroom_mantissa).i128(peak_deficit_mantissa);
    match triggering_obligation_oid {
        Some(oid) => {
            w.u8(1).fixed(&oid);
        }
        None => {
            w.u8(0);
        }
    }
    let recomputed_digest = hash_parts(LIQUIDITY_ENVELOPE_FORMAT, &[&w.buf]);

    Ok(VerifiedLiquidityEnvelope {
        as_of,
        horizon_end,
        ordering,
        initial_cash,
        first_breach_date,
        min_headroom_mantissa,
        peak_deficit_mantissa,
        triggering_obligation_oid,
        points: replayed_points,
        certificate_digest: recomputed_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn build_envelope_wire(
        as_of: i32,
        horizon_end: i32,
        ordering_tag: u8,
        initial_cash: i128,
        outflows: &[EnvelopeOutflow],
        inflows: &[EnvelopeInflow],
        lines: &[EnvelopeCreditLine],
        covenants: &[EnvelopeCovenant],
        first_breach: Option<i32>,
        min_headroom: i128,
        peak_deficit: i128,
        trigger: Option<[u8; 32]>,
        points: &[VerifiedLiquidityPoint],
    ) -> (Vec<u8>, [u8; 32]) {
        let mut digest_body = Writer::default();
        digest_body
            .i32(as_of)
            .i32(horizon_end)
            .u8(ordering_tag)
            .i128(initial_cash)
            .count(outflows.len());
        for o in outflows {
            digest_body
                .fixed(&o.obligation_oid)
                .i32(o.due_date)
                .i128(o.amount_mantissa);
        }
        digest_body.count(inflows.len());
        for i in inflows {
            digest_body
                .fixed(&i.inflow_oid)
                .i32(i.due_date)
                .i128(i.amount_mantissa);
        }
        digest_body.count(lines.len());
        for c in lines {
            digest_body
                .fixed(&c.facility_oid)
                .i128(c.ceiling_mantissa)
                .i32(c.available_from)
                .i32(c.expires_on);
        }
        digest_body.count(covenants.len());
        for f in covenants {
            digest_body
                .fixed(&f.covenant_oid)
                .i128(f.min_cash_mantissa)
                .i32(f.effective_from)
                .i32(f.effective_through);
        }
        match first_breach {
            Some(d) => {
                digest_body.u8(1).i32(d);
            }
            None => {
                digest_body.u8(0);
            }
        }
        digest_body.i128(min_headroom).i128(peak_deficit);
        match trigger {
            Some(oid) => {
                digest_body.u8(1).fixed(&oid);
            }
            None => {
                digest_body.u8(0);
            }
        }
        let digest = hash_parts(LIQUIDITY_ENVELOPE_FORMAT, &[&digest_body.buf]);

        let mut w = Writer::default();
        w.fixed(LIQUIDITY_ENVELOPE_FORMAT)
            .fixed(&digest_body.buf)
            .count(points.len());
        for p in points {
            w.i32(p.day)
                .i128(p.opening_cash)
                .i128(p.outflows)
                .i128(p.inflows)
                .i128(p.closing_cash)
                .i128(p.credit_ceiling)
                .i128(p.covenant_floor)
                .i128(p.min_headroom);
        }
        w.fixed(&digest);
        (w.buf, digest)
    }

    #[test]
    fn cash_flow_rejects_resealed_double_counting_even_with_correct_pins() {
        let payment = EnvelopeOutflow {
            obligation_oid: [1; 32],
            due_date: 100,
            amount_mantissa: 100,
        };
        let receipt = EnvelopeInflow {
            inflow_oid: [2; 32],
            due_date: 100,
            amount_mantissa: 100,
        };
        let line = EnvelopeCreditLine {
            facility_oid: [3; 32],
            ceiling_mantissa: 100,
            available_from: 100,
            expires_on: 100,
        };
        // Each counterfeit trajectory balances exactly with the duplicated
        // input and carries its own valid digest. Only its identity is wrong.
        for (payments, receipts, lines, predicate) in [
            (2, 1, 1, "solvency_outflow"),
            (1, 2, 0, "solvency_inflow"),
            (1, 0, 2, "solvency_credit_line"),
        ] {
            let mut expect = SolvencyEnvelopeExpectation::default();
            expect
                .pinned_obligation_due_dates
                .insert(payment.obligation_oid, 100);
            if lines != 0 {
                expect.pinned_credit_ceilings.insert(line.facility_oid, 100);
            }
            let point = VerifiedLiquidityPoint {
                day: 100,
                opening_cash: 0,
                outflows: 100 * payments as i128,
                inflows: 100 * receipts as i128,
                closing_cash: 100 * (receipts as i128 - payments as i128),
                credit_ceiling: 100 * lines as i128,
                covenant_floor: 0,
                min_headroom: if payments == 2 { 0 } else { 100 },
            };
            let (bytes, digest) = build_envelope_wire(
                100,
                100,
                2,
                0,
                &[payment; 2][..payments],
                &[receipt; 2][..receipts],
                &[line; 2][..lines],
                &[],
                None,
                point.min_headroom,
                0,
                None,
                &[point],
            );
            expect.expected_certificate_digest = Some(digest);
            let err = verify_cash_flow_liquidity_envelope(&bytes, &expect).unwrap_err();
            assert_eq!(err.predicate, predicate);
        }
    }

    #[test]
    fn cash_flow_rejects_resealed_payment_attribution_when_credit_expired_first() {
        let outflows = [
            EnvelopeOutflow {
                obligation_oid: [1; 32],
                due_date: 100,
                amount_mantissa: 100,
            },
            EnvelopeOutflow {
                obligation_oid: [2; 32],
                due_date: 101,
                amount_mantissa: 50,
            },
        ];
        let line = EnvelopeCreditLine {
            facility_oid: [3; 32],
            ceiling_mantissa: 100,
            available_from: 100,
            expires_on: 100,
        };
        let points = [
            VerifiedLiquidityPoint {
                day: 100,
                opening_cash: 0,
                outflows: 100,
                inflows: 0,
                closing_cash: -100,
                credit_ceiling: 100,
                covenant_floor: 0,
                min_headroom: 0,
            },
            VerifiedLiquidityPoint {
                day: 101,
                opening_cash: -100,
                outflows: 50,
                inflows: 0,
                closing_cash: -150,
                credit_ceiling: 0,
                covenant_floor: 0,
                min_headroom: -150,
            },
        ];
        for ordering in [1, 2] {
            let check = |trigger| {
                let (wire, _) = build_envelope_wire(
                    100,
                    101,
                    ordering,
                    0,
                    &outflows,
                    &[],
                    &[line],
                    &[],
                    Some(101),
                    -150,
                    150,
                    trigger,
                    &points,
                );
                verify_cash_flow_liquidity_envelope(&wire, &SolvencyEnvelopeExpectation::default())
            };
            assert_eq!(check(None).unwrap().triggering_obligation_oid, None);
            let wrong = check(Some(outflows[1].obligation_oid)).unwrap_err();
            assert_eq!(wrong.predicate, "solvency_envelope_recomputation");

            // A renewed facility effective the next day covers the opening
            // gap. In this case the new payment really did cause the breach.
            let renewal = EnvelopeCreditLine {
                available_from: 101,
                expires_on: 101,
                ..line
            };
            let mut renewed = points;
            renewed[1].credit_ceiling = 100;
            renewed[1].min_headroom = -50;
            let (wire, _) = build_envelope_wire(
                100,
                101,
                ordering,
                0,
                &outflows,
                &[],
                &[line, renewal],
                &[],
                Some(101),
                -50,
                50,
                Some(outflows[1].obligation_oid),
                &renewed,
            );
            let verified =
                verify_cash_flow_liquidity_envelope(&wire, &SolvencyEnvelopeExpectation::default())
                    .unwrap();
            assert_eq!(
                verified.triggering_obligation_oid,
                Some(outflows[1].obligation_oid)
            );
        }
    }

    /// Acceptance test for `fa-r8zg.3`: pure-`std` offline min-plus liquidity
    /// envelope replay and planted negative controls (+1-day maturity perturbation,
    /// 1-cent credit-line ceiling reduction, and falsified solvent claim).
    #[test]
    fn cash_flow_solvency_offline_replay_and_tamper_controls() {
        let ob_oid = [0x11u8; 32];
        let inf_oid = [0x33u8; 32];
        let line_oid = [0x44u8; 32];
        let outflows = [EnvelopeOutflow {
            obligation_oid: ob_oid,
            due_date: 105,
            amount_mantissa: 500,
        }];
        let inflows = [EnvelopeInflow {
            inflow_oid: inf_oid,
            due_date: 105,
            amount_mantissa: 600,
        }];
        let lines = [EnvelopeCreditLine {
            facility_oid: line_oid,
            ceiling_mantissa: 200,
            available_from: 100,
            expires_on: 130,
        }];
        // Initial cash 100 + credit line 200 = 300 headroom on day 100.
        // Day 105 under ConservativeOutflowsFirst: 100 - 500 = -400 + 200 credit = -200 headroom!
        let points = [
            VerifiedLiquidityPoint {
                day: 100,
                opening_cash: 100,
                outflows: 0,
                inflows: 0,
                closing_cash: 100,
                credit_ceiling: 200,
                covenant_floor: 0,
                min_headroom: 300,
            },
            VerifiedLiquidityPoint {
                day: 105,
                opening_cash: 100,
                outflows: 500,
                inflows: 600,
                closing_cash: 200,
                credit_ceiling: 200,
                covenant_floor: 0,
                min_headroom: -200,
            },
        ];
        let (valid_bytes, digest) = build_envelope_wire(
            100,
            130,
            1, // ConservativeOutflowsFirst
            100,
            &outflows,
            &inflows,
            &lines,
            &[],
            Some(105),
            -200,
            200,
            Some(ob_oid),
            &points,
        );

        let mut expect = SolvencyEnvelopeExpectation {
            expected_certificate_digest: Some(digest),
            ..SolvencyEnvelopeExpectation::default()
        };
        expect.pinned_obligation_due_dates.insert(ob_oid, 105);
        expect.pinned_credit_ceilings.insert(line_oid, 200);

        // Positive control.
        let verified = verify_cash_flow_liquidity_envelope(&valid_bytes, &expect)
            .expect("valid liquidity envelope must verify offline");
        assert_eq!(verified.first_breach_date, Some(105));
        assert_eq!(verified.peak_deficit_mantissa, 200);
        assert_eq!(verified.triggering_obligation_oid, Some(ob_oid));

        // Negative control 1: perturb obligation maturity date by +1 day (105 -> 106).
        let shifted_outflows = [EnvelopeOutflow {
            due_date: 106,
            ..outflows[0]
        }];
        let (shifted_bytes, _) = build_envelope_wire(
            100,
            130,
            1,
            100,
            &shifted_outflows,
            &inflows,
            &lines,
            &[],
            Some(105),
            -200,
            200,
            Some(ob_oid),
            &points,
        );
        let err = verify_cash_flow_liquidity_envelope(&shifted_bytes, &expect)
            .expect_err("+1-day maturity perturbation must be rejected");
        assert_eq!(err.predicate, "solvency_maturity_tamper");
        assert!(err.message.contains("obligation_oid="), "{}", err.message);
        assert!(err.message.contains(&hex32(&ob_oid)));
        assert!(
            err.message
                .contains("headroom_delta=500 headroom_from_day=105 headroom_through_day=105")
        );

        // Date changes remain a pin failure even if both installments
        // are already due on the opening day and liquidity is unchanged.
        let overdue = [EnvelopeOutflow {
            due_date: 99,
            ..outflows[0]
        }];
        let (overdue_bytes, _) = build_envelope_wire(
            100,
            130,
            1,
            100,
            &overdue,
            &inflows,
            &lines,
            &[],
            Some(105),
            -200,
            200,
            Some(ob_oid),
            &points,
        );
        for (pinned_due, impact) in [
            (i32::MIN, "headroom_delta=0"),
            (100, "headroom_delta=0"),
            (
                101,
                "headroom_delta=-500 headroom_from_day=100 headroom_through_day=100",
            ),
            (
                i32::MAX,
                "headroom_delta=-500 headroom_from_day=100 headroom_through_day=130",
            ),
        ] {
            let mut pin = expect.clone();
            pin.pinned_obligation_due_dates.insert(ob_oid, pinned_due);
            let err = verify_cash_flow_liquidity_envelope(&overdue_bytes, &pin).unwrap_err();
            assert_eq!(err.predicate, "solvency_maturity_tamper");
            assert!(err.message.ends_with(impact), "{}", err.message);
        }

        // Negative control 2: reduce credit-line ceiling by 1 cent (200 -> 199).
        let trimmed_lines = [EnvelopeCreditLine {
            ceiling_mantissa: 199,
            ..lines[0]
        }];
        let (trimmed_bytes, _) = build_envelope_wire(
            100,
            130,
            1,
            100,
            &outflows,
            &inflows,
            &trimmed_lines,
            &[],
            Some(105),
            -201,
            201,
            Some(ob_oid),
            &points,
        );
        let err = verify_cash_flow_liquidity_envelope(&trimmed_bytes, &expect)
            .expect_err("1-cent credit-line ceiling reduction must be rejected");
        assert_eq!(err.predicate, "solvency_credit_ceiling_tamper");
        assert!(err.message.contains("headroom_delta=-1"), "{}", err.message);

        // Negative control 3: falsified solvent claim (first_breach=None) rejected on replay.
        let (forged_solvent, _) = build_envelope_wire(
            100,
            130,
            1,
            100,
            &outflows,
            &inflows,
            &lines,
            &[],
            None,
            300,
            0,
            None,
            &points,
        );
        let err = verify_cash_flow_liquidity_envelope(
            &forged_solvent,
            &SolvencyEnvelopeExpectation::default(),
        )
        .expect_err("falsified solvent summary must be rejected by independent min-plus replay");
        assert_eq!(err.predicate, "solvency_envelope_recomputation");
        assert!(
            err.message.contains("headroom_delta=500"),
            "{}",
            err.message
        );
    }
}
