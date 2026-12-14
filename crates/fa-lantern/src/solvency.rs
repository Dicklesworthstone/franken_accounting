//! Cash-flow and balance-sheet solvency with authenticated obligation,
//! commitment maturity, and valuation schedules (plan §11.6, `FA-EVID-L52`,
//! `FA-EVID-L53`, beads `fa-5dpd`, `fa-8j3g`, `fa-r8zg.3`).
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

mod balance_sheet;
mod cash_flow;
mod liquidity_envelope;
#[cfg(test)]
mod tests;

pub use balance_sheet::{
    AppliedValuationRecord, AuthenticatedValuationSchedule, BalanceSheetSolvencyReport,
    DeclaredValuationInput, UnitBalanceSheetSolvency, evaluate_balance_sheet_solvency,
    valuation_schedule_from_inline_extensions,
};
pub use cash_flow::{
    AuthenticatedObligationSchedule, CashFlowSolvencyReport, DeclaredCommitment, ExpectedInflow,
    ScheduledObligation, UnitCashFlowSolvency,
};
pub(crate) use cash_flow::{
    CashFlowHorizon, evaluate_cash_flow_position, inline_obligations, run_unscheduled_book_screen,
};
#[cfg(test)]
pub(crate) use cash_flow::{evaluate_cash_flow_solvency, schedule_from_inline_extensions};
pub use liquidity_envelope::{
    CovenantFloor, CreditLineFacility, LiquidityEnvelope, LiquidityEnvelopePoint, SameDayOrder,
    ScheduledCashInflow, ScheduledCashOutflow, evaluate_liquidity_envelope,
};

/// The inline terms' types and codec live in fa-model, where the kernel
/// validates them against the legs before an entry carrying them posts.
pub use fa_model::obligation::{InlineObligationTerms, ObligationInstallment, ObligationStatus};

/// The valuation inputs' types and codec live in fa-model, where the kernel
/// validates extension 34 before an entry carrying it posts (`fa-8j3g`).
pub use fa_model::valuation::{
    InlineValuationTerms, ValuationApplicabilityLaw, ValuationBasisLaw, ValuationSubject,
};

use fa_model::{EvidenceRef, Oid};
use fa_time::DateDay;

use crate::{LanternError, Snapshot, SnapshotEntry};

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

#[cfg(test)]
#[test]
fn cash_flow_horizon_uses_maturity_not_booking_date() {
    tests::run_cash_flow_horizon_uses_maturity_not_booking_date();
}

#[cfg(test)]
#[test]
fn settlements_and_commitments_are_counted_once() {
    tests::run_settlements_and_commitments_are_counted_once();
}

#[cfg(test)]
#[test]
fn horizon_day_arithmetic_is_checked() {
    tests::run_horizon_day_arithmetic_is_checked();
}

#[cfg(test)]
#[test]
fn contra_assets_reduce_the_declared_asset_basis() {
    tests::run_contra_assets_reduce_the_declared_asset_basis();
}

#[cfg(test)]
#[test]
fn historical_register_assertion_is_not_current_fair_value() {
    tests::run_historical_register_assertion_is_not_current_fair_value();
}

#[cfg(test)]
#[test]
fn explicit_valuation_inputs_are_visible_applicable_and_cited() {
    tests::run_explicit_valuation_inputs_are_visible_applicable_and_cited();
}

#[cfg(test)]
#[test]
fn cash_flow_solvency_counts_obligations_open_at_the_as_of_day() {
    tests::run_cash_flow_solvency_counts_obligations_open_at_the_as_of_day();
}

#[cfg(test)]
#[test]
fn balance_sheet_reads_no_valuation_posted_after_the_as_of_day() {
    tests::run_balance_sheet_reads_no_valuation_posted_after_the_as_of_day();
}

#[cfg(test)]
#[test]
fn cash_flow_solvency_min_plus_envelope() {
    tests::run_cash_flow_solvency_min_plus_envelope();
}
