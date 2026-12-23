//! The catalog the surfaces call (plan §11.1; Appendix D `fa procedure
//! list|run <id>`): every registered row, and a registered procedure built
//! from its id, explicit parameters and declared inputs passed by handle.
//! A row that exists in `procedures.toml` but has no implementation in this
//! build is refused by name, never silently skipped.

mod network;
pub use network::{NetworkTrace, RestitutionOrder};

use fa_registry::lantern_calibration::LanternCalibration;
use fa_registry::procedures::{Procedure as Row, Procedures};
use fgdb_types::VId;

use crate::aging::{InventoryAging, OpenItemsAging};
use crate::assertion_drift::AssertionDrift;
use crate::bank_reconciliation::BankStatementDrift;
pub use crate::conformal::{
    DetectorThresholdCard, E_VALUE_SCALE, EValueCalibrator, EbhFindingInput, EbhFindingOutcome,
    EbhFindingsCard, LabeledDetectorMetrics, SplitConformalBound, ThresholdCandidateEvaluation,
    WilsonIntervalBps, calibrate_detector_threshold, calibrate_findings_ebh,
    calibrate_split_conformal, conformal_e_value_scaled, wilson_interval_95_bps,
};
use crate::cutoff::{
    ConfirmCoverage, DamagesAttestedBaseline, DistributionProRata, DistributionRisingTide,
    ExpenseCapitalization, LookbackFraudulentTransfer, LookbackPreferences, PartyMasterChanges,
    PayrollGhost, PeriodBoundary, PonziMotif, PonziNetInvestment, ReconAttestedRegisterCompare,
    ReconIntercompany, ReconLapping, ReversalPatterns, SolvencyBalanceSheetTest,
    SolvencyCashFlowTest, SubsequentEvents, UnrecordedLiabilities,
};
use crate::digits::{FirstDigit, FirstTwoDigits, SecondDigit};
use crate::duplicates::{Near, SameSameDifferent, SameSameSame};
use crate::graph::{
    CircularFlows, Communities, Concentration, IdentityResolution, Layering, PartyCircularFlows,
    PartyCommunities, PartyConcentration, PartyLayering, RelatedPartyExposure, RoundTrips,
    ShellSignature, Structuring, UltimateBeneficiary,
};
use crate::jet::{
    IntercompanyUnmatched, LargeRoundReversals, ManualVsRule, PeriodEndTiming, PostClosing,
    RoundAmounts, SelfApproved, SelfSourcedEvidence, SuspenseAging, ThinDescriptions,
    UnusualAccounts, UnusualPreparers, Weekend, WeekendHoliday,
};
use crate::kiting::Kiting;
use crate::numbers::{RelativeSizeFactor, RoundAmountDensity, SequenceGaps, ThresholdSplitting};
use crate::trace::{Law, Trace};
use crate::{LanternError, Params, Procedure};

/// Declared inputs a surface passes by handle; a procedure that declares
/// one and does not receive it is refused naming the input.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Inputs {
    pub account: Option<VId>,
    pub source: Option<VId>,
}

/// Every registered row, in registry order.
pub fn registered() -> Result<Vec<Row>, LanternError> {
    Ok(Procedures::embedded()?.rows)
}

/// The measured precision, recall and clean-corpus flag rate of every
/// `calibration = "corpus"` procedure (registries/lantern_calibration.toml,
/// fa-4psc), verified against exact 95% Wilson confidence intervals.
pub fn calibration() -> Result<LanternCalibration, LanternError> {
    let cal = LanternCalibration::embedded()?;
    for row in &cal.rows {
        let tn = row.clean_entries.saturating_sub(row.clean_flagged);
        let metrics = LabeledDetectorMetrics::from_counts(
            row.true_positives,
            row.false_positives,
            tn,
            row.false_negatives,
        );
        let clean = wilson_interval_95_bps(row.clean_flagged, row.clean_entries);
        if metrics.precision.point_estimate_bps != row.precision_bps
            || metrics.precision.lower_bps != row.precision_lower_bps
            || metrics.precision.upper_bps != row.precision_upper_bps
            || metrics.recall.point_estimate_bps != row.recall_bps
            || metrics.recall.lower_bps != row.recall_lower_bps
            || metrics.recall.upper_bps != row.recall_upper_bps
            || clean.point_estimate_bps != row.clean_rate_bps
            || clean.upper_bps != row.clean_rate_upper_bps
        {
            return Err(LanternError::Parameter {
                procedure: row.id.clone(),
                name: "lantern_calibration".into(),
                message: "calibration row Wilson interval does not match confusion counts".into(),
            });
        }
    }
    Ok(cal)
}

/// Build the registered procedure `id` with `params` (which must belong to
/// `id`) and `inputs`.
pub fn build(id: &str, params: Params, inputs: Inputs) -> Result<Box<dyn Procedure>, LanternError> {
    let row = crate::bind(id)?;
    let need = |name: &str, handle: Option<VId>| {
        handle.ok_or_else(|| LanternError::Parameter {
            procedure: row.id.clone(),
            name: name.to_string(),
            message: format!("declared input `{name}` is required; pass it by handle"),
        })
    };
    let procedure: Box<dyn Procedure> = match id {
        RoundAmounts::ID => Box::new(RoundAmounts::with(params)),
        PeriodEndTiming::ID => Box::new(PeriodEndTiming::with(params)),
        PostClosing::ID => Box::new(PostClosing::with(params)),
        Weekend::ID => Box::new(Weekend::with(params)),
        WeekendHoliday::ID => Box::new(WeekendHoliday::with(params)),
        SelfApproved::ID => Box::new(SelfApproved::with(params)),
        SelfSourcedEvidence::ID => Box::new(SelfSourcedEvidence::with(params)),
        ThinDescriptions::ID => Box::new(ThinDescriptions::with(params)),
        UnusualAccounts::ID => Box::new(UnusualAccounts::with(params)),
        UnusualPreparers::ID => Box::new(UnusualPreparers::with(params)),
        ManualVsRule::ID => Box::new(ManualVsRule::with(params)),
        LargeRoundReversals::ID => Box::new(LargeRoundReversals::with(params)),
        SuspenseAging::ID => Box::new(SuspenseAging::with(params)),
        IntercompanyUnmatched::ID => Box::new(IntercompanyUnmatched::with(params)),
        SameSameSame::ID => Box::new(SameSameSame::with(params)),
        SameSameDifferent::ID => Box::new(SameSameDifferent::with(params)),
        Near::ID => Box::new(Near::with(params)),
        SequenceGaps::ID => Box::new(SequenceGaps::with(params)),
        RelativeSizeFactor::ID => Box::new(RelativeSizeFactor::with(params)),
        RoundAmountDensity::ID => Box::new(RoundAmountDensity::with(params)),
        ThresholdSplitting::ID => Box::new(ThresholdSplitting::with(params)),
        PeriodBoundary::ID => Box::new(PeriodBoundary::with(params)),
        ReconIntercompany::ID => Box::new(ReconIntercompany::with(params)),
        ReconLapping::ID => Box::new(ReconLapping::with(params)),
        ReconAttestedRegisterCompare::ID => Box::new(ReconAttestedRegisterCompare::with(params)),
        BankStatementDrift::ID => Box::new(BankStatementDrift::with(params)),
        Kiting::ID => Box::new(Kiting::with(params)),
        AssertionDrift::ID => Box::new(AssertionDrift::with(params)),
        UnrecordedLiabilities::ID => Box::new(UnrecordedLiabilities::with(params)),
        SubsequentEvents::ID => Box::new(SubsequentEvents::with(params)),
        PartyMasterChanges::ID => Box::new(PartyMasterChanges::with(params)),
        PayrollGhost::ID => Box::new(PayrollGhost::with(params)),
        ExpenseCapitalization::ID => Box::new(ExpenseCapitalization::with(params)),
        ReversalPatterns::ID => Box::new(ReversalPatterns::with(params)),
        ConfirmCoverage::ID => Box::new(ConfirmCoverage::with(params)),
        SolvencyBalanceSheetTest::ID => Box::new(SolvencyBalanceSheetTest::with(params)),
        SolvencyCashFlowTest::ID => Box::new(SolvencyCashFlowTest::with(params)),
        LookbackPreferences::ID => Box::new(LookbackPreferences::with(params)),
        LookbackFraudulentTransfer::ID => Box::new(LookbackFraudulentTransfer::with(params)),
        PonziNetInvestment::ID => Box::new(PonziNetInvestment::with(params)),
        PonziMotif::ID => Box::new(PonziMotif::with(params)),
        DistributionRisingTide::ID => Box::new(DistributionRisingTide::with(params)),
        DistributionProRata::ID => Box::new(DistributionProRata::with(params)),
        DamagesAttestedBaseline::ID => Box::new(DamagesAttestedBaseline::with(params)),
        FirstDigit::ID => Box::new(FirstDigit::with(params)),
        SecondDigit::ID => Box::new(SecondDigit::with(params)),
        FirstTwoDigits::ID => Box::new(FirstTwoDigits::with(params)),
        OpenItemsAging::ID => Box::new(OpenItemsAging::with(params)),
        InventoryAging::ID => Box::new(InventoryAging::with(params)),
        RoundTrips::ID => Box::new(RoundTrips::with(params)),
        Structuring::ID => Box::new(Structuring::with(params)),
        CircularFlows::ID => Box::new(CircularFlows::with(params)),
        PartyCircularFlows::ID => Box::new(PartyCircularFlows::with(params)),
        PartyCommunities::ID => Box::new(PartyCommunities::with(params)),
        UltimateBeneficiary::ID => Box::new(UltimateBeneficiary::with(params)),
        PartyConcentration::ID => Box::new(PartyConcentration::with(params)),
        Layering::ID => Box::new(Layering::with(params)),
        PartyLayering::ID => Box::new(PartyLayering::with(params)),
        Communities::ID => Box::new(Communities::with(params)),
        RelatedPartyExposure::ID => Box::new(RelatedPartyExposure::with(params)),
        ShellSignature::ID => Box::new(ShellSignature::with(params)),
        Concentration::ID => Box::new(Concentration::with(params)),
        IdentityResolution::ID => Box::new(IdentityResolution::with(params)),
        "trace.network_libr"
        | "trace.network_fifo"
        | "trace.network_lifo"
        | "trace.network_pro_rata" => Box::new(NetworkTrace::with(
            id,
            params,
            need("account", inputs.account)?,
            need("source", inputs.source)?,
        )?),
        "trace.restitution_order" => Box::new(RestitutionOrder::with(
            params,
            need("account", inputs.account)?,
            need("source", inputs.source)?,
        )),
        "trace.libr" | "trace.fifo" | "trace.lifo" | "trace.pro_rata" => {
            let law = match id {
                "trace.libr" => Law::Libr,
                "trace.fifo" => Law::Fifo,
                "trace.lifo" => Law::Lifo,
                _ => Law::ProRata,
            };
            let account = need("account", inputs.account)?;
            let source = need("source", inputs.source)?;
            Box::new(Trace::with(law, params, account, source))
        }
        _ => {
            return Err(LanternError::Parameter {
                procedure: row.id.clone(),
                name: "id".into(),
                message: "registered in procedures.toml but not implemented in this build".into(),
            });
        }
    };
    Ok(procedure)
}

/// Construct the current or an explicitly retained algorithm version.
pub fn build_version(
    id: &str,
    version: u16,
    params: Params,
    inputs: Inputs,
) -> Result<Box<dyn Procedure>, LanternError> {
    crate::bind_version(id, version)?;
    match (id, version) {
        (RoundAmounts::ID, 1) => Ok(Box::new(RoundAmounts::with_version(params, 1))),
        (PeriodEndTiming::ID, 1) => Ok(Box::new(PeriodEndTiming::with_version(params, 1))),
        (Layering::ID, 2) => Ok(Box::new(Layering::with_version(params, 2))),
        (PartyLayering::ID, 2) => Ok(Box::new(PartyLayering::with_version(params, 2))),
        (ReconIntercompany::ID, 2) => Ok(Box::new(ReconIntercompany::with_version(params, 2))),
        (ReconLapping::ID, 2) => Ok(Box::new(ReconLapping::with_version(params, 2))),
        (ReconLapping::ID, 3) => Ok(Box::new(ReconLapping::with_version(params, 3))),
        (SolvencyCashFlowTest::ID, 5 | 6) => {
            Ok(Box::new(SolvencyCashFlowTest::retained(params, version)?))
        }
        (LookbackPreferences::ID, 3) => Ok(Box::new(LookbackPreferences::with_version(params, 3))),
        (LookbackFraudulentTransfer::ID, 1) => Ok(Box::new(
            LookbackFraudulentTransfer::with_version(params, 1),
        )),
        (PayrollGhost::ID, 2) => Ok(Box::new(PayrollGhost::with_version(params, 2))),
        (PonziMotif::ID, 1) => Ok(Box::new(PonziMotif::with_version(params, 1))),
        _ => build(id, params, inputs),
    }
}

#[cfg(test)]
mod network_tests {
    use super::*;

    #[test]
    fn network_catalog_requires_both_handles_and_matches_the_registry() {
        for id in [
            "trace.network_libr",
            "trace.network_fifo",
            "trace.network_lifo",
            "trace.network_pro_rata",
            "trace.restitution_order",
        ] {
            let p = build(
                id,
                Params::defaults(id).unwrap(),
                Inputs {
                    account: Some(VId(1)),
                    source: Some(VId(2)),
                },
            )
            .unwrap();
            assert_eq!(p.id(), id);
            assert_eq!(p.version(), crate::bind(id).unwrap().version);
            assert_eq!(p.inputs().len(), 2);
            for input in [
                Inputs::default(),
                Inputs {
                    account: Some(VId(1)),
                    source: None,
                },
            ] {
                assert!(matches!(
                    build(id, Params::defaults(id).unwrap(), input),
                    Err(LanternError::Parameter { .. })
                ));
            }
        }
    }
}
