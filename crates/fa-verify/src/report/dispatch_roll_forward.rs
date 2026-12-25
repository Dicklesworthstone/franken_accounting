//! Dispatch branches for roll-forward compositions (equity, equity diff,
//! direct/policy/split/indirect cash flow) and trial-balance compositions
//! (summary, native subledger, external feed).

use crate::blake3::hash_parts;

use super::replay::{TrialBalanceReplay, replay_trial_balance};
use super::{
    ExternalFeedManifest, ExternalFeedRequest, ReplayCtx, ReportError, VerifiedCashFlowBasis,
    VerifiedReport, cash_flow, cash_flow_split, equity, equity_diff, external_feed, failed,
    indirect_cash_flow, native_subledger, roll_forward, summary,
};

pub(super) struct TrialBalanceTailInputs<'a> {
    pub(super) roll_forward: Option<&'a roll_forward::Certificate<'a>>,
    pub(super) equity: Option<&'a equity::Certificate<'a>>,
    pub(super) equity_diff: Option<&'a equity_diff::Certificate<'a>>,
    pub(super) cash: Option<&'a cash_flow::Certificate<'a>>,
    pub(super) cash_policy: Option<&'a cash_flow::policy::Certificate<'a>>,
    pub(super) split_cash: Option<&'a cash_flow_split::Certificate<'a>>,
    pub(super) indirect_cash: Option<&'a indirect_cash_flow::Certificate<'a>>,
    pub(super) summary: Option<&'a summary::Certificate<'a>>,
    pub(super) native_subledger: Option<&'a native_subledger::Certificate<'a>>,
    pub(super) external_feed: Option<&'a external_feed::Certificate<'a>>,
    pub(super) recipient_external_feed:
        Option<(&'a ExternalFeedRequest, Option<&'a ExternalFeedManifest>)>,
}

pub(super) fn replay_trial_balance_and_compositions(
    mut ctx: ReplayCtx<'_>,
    inputs: TrialBalanceTailInputs<'_>,
) -> Result<VerifiedReport, ReportError> {
    let TrialBalanceReplay {
        effective_through: through,
        activity,
        periods,
        rows,
        output,
    } = replay_trial_balance(
        &ctx.cert,
        &ctx.historical.schema,
        ctx.dimension.as_ref(),
        &ctx.historical.dimension_history,
        &ctx.envelopes,
        &ctx.records,
        &ctx.legs,
        &ctx.historical.infos,
        &ctx.historical.resolved,
        &ctx.historical.visible_migrations,
    )?;
    if ctx.dimension.is_some()
        && ctx.major == 2
        && rows
            .iter()
            .any(|row| ctx.units.binary_search(&row.unit).is_err())
    {
        return Err(failed(
            "registry_closure",
            "dimension trial-balance rows use a unit absent from the authenticated registry",
        ));
    }
    let certificate_digest = ctx.certificate_digest;
    if let Some(certificate) = inputs.roll_forward {
        let (roll_forward, output) = roll_forward::replay(
            certificate,
            ctx.cert.book,
            ctx.cert.known_at,
            ctx.cert.digest,
            &ctx.units,
            &ctx.historical.schema,
            &ctx.envelopes,
            &ctx.historical.infos,
            &ctx.legs,
            &ctx.historical.visible_migrations,
            &rows,
        )?;
        if let Some(equity_certificate) = inputs.equity {
            let (equity_roll_forward, output) = equity::replay(
                equity_certificate,
                roll_forward,
                certificate.digest,
                &ctx.historical.schema,
                &ctx.envelopes,
                &ctx.historical.infos,
                &rows,
            )?;
            let (equity_roll_forward, equity_roll_forward_diff, output) =
                if let Some(comparison) = inputs.equity_diff {
                    let (comparison, output) = equity_diff::replay(
                        comparison,
                        equity_roll_forward,
                        &ctx.units,
                        &ctx.envelopes,
                        &ctx.records,
                        &ctx.bodies,
                        &ctx.legs,
                    )?;
                    (None, Some(comparison), output)
                } else {
                    (Some(equity_roll_forward), None, output)
                };
            let output_digest = hash_parts(b"fa:report-output:v1", &[&output]);
            let mut verified = ctx.into_report(certificate_digest, output_digest, output);
            verified.effective_through = Some(certificate.effective_through);
            verified.equity_roll_forward = equity_roll_forward;
            verified.equity_roll_forward_diff = equity_roll_forward_diff;
            return Ok(verified);
        }
        if inputs.cash.is_some() || inputs.split_cash.is_some() {
            let (basis, output) = if let Some(cash_certificate) = inputs.cash {
                let (mut cash_flow, mut output) =
                    cash_flow::replay(cash_certificate, roll_forward, certificate.digest)?;
                if let Some(policy) = inputs.cash_policy {
                    let (verified, policy_output) = cash_flow::policy::replay(
                        policy,
                        &cash_flow::policy::Source {
                            ledger: &cash_flow.ledger,
                            classified: cash_flow::policy::Classified::Whole(&cash_flow.definition),
                            digest: cash_certificate.digest,
                            output: &output,
                        },
                        &ctx.historical.schema,
                        &ctx.envelopes,
                        &ctx.legs,
                        &ctx.historical.by_digest,
                    )?;
                    cash_flow.policy = Some(verified);
                    output = policy_output;
                    (VerifiedCashFlowBasis::Policy(cash_flow), output)
                } else {
                    (VerifiedCashFlowBasis::Explicit(cash_flow), output)
                }
            } else {
                let split_certificate = inputs
                    .split_cash
                    .ok_or_else(|| failed("supported_report", "cash source is missing"))?;
                let (mut split, output) =
                    cash_flow_split::replay(split_certificate, roll_forward, certificate.digest)?;
                if let Some(policy) = inputs.cash_policy {
                    let (verified, policy_output) = cash_flow::policy::replay(
                        policy,
                        &cash_flow::policy::Source {
                            ledger: &split.ledger,
                            classified: cash_flow::policy::Classified::Divided(&split.definition),
                            digest: split_certificate.digest,
                            output: &output,
                        },
                        &ctx.historical.schema,
                        &ctx.envelopes,
                        &ctx.legs,
                        &ctx.historical.by_digest,
                    )?;
                    split.policy = Some(verified);
                    (VerifiedCashFlowBasis::DividedPolicy(split), policy_output)
                } else {
                    (VerifiedCashFlowBasis::Split(split), output)
                }
            };
            let effective_through = Some(basis.ledger().effective_through);
            let (cash_flow, split_cash_flow, indirect_cash_flow, output) = if let Some(indirect) =
                inputs.indirect_cash
            {
                let (report, output) = indirect_cash_flow::replay(
                    indirect,
                    basis,
                    &output,
                    indirect_cash_flow::Sources {
                        native_source_digest: ctx.cert.digest,
                        registered_units: &ctx.units,
                        schema: &ctx.historical.schema,
                        envelopes: &ctx.envelopes,
                        infos: &ctx.historical.infos,
                        legs: &ctx.legs,
                        visible_migrations: &ctx.historical.visible_migrations,
                        resolved: &ctx.historical.resolved,
                        source_rows: &rows,
                    },
                )?;
                (None, None, Some(report), output)
            } else {
                match basis {
                    VerifiedCashFlowBasis::Explicit(report)
                    | VerifiedCashFlowBasis::Policy(report) => (Some(report), None, None, output),
                    VerifiedCashFlowBasis::Split(report)
                    | VerifiedCashFlowBasis::DividedPolicy(report) => {
                        (None, Some(report), None, output)
                    }
                }
            };
            let output_digest = hash_parts(b"fa:report-output:v1", &[&output]);
            let mut verified = ctx.into_report(certificate_digest, output_digest, output);
            verified.effective_through = effective_through;
            verified.cash_flow = cash_flow;
            verified.split_cash_flow = split_cash_flow;
            verified.indirect_cash_flow = indirect_cash_flow;
            return Ok(verified);
        }
        let output_digest = hash_parts(b"fa:report-output:v1", &[&output]);
        let mut verified = ctx.into_report(certificate_digest, output_digest, output);
        verified.effective_through = Some(roll_forward.effective_through);
        verified.roll_forward = Some(roll_forward);
        return Ok(verified);
    }
    let (summary, output) = if let Some(certificate) = inputs.summary {
        let (report, output) = summary::replay(
            certificate,
            ctx.cert.book,
            ctx.cert.known_at,
            ctx.cert.digest,
            &ctx.historical.schema,
            &rows,
            &output,
            &ctx.units,
        )?;
        (Some(report), output)
    } else {
        (None, output)
    };
    let (native_subledger, output) = if let Some(certificate) = inputs.native_subledger {
        let (report, output) = native_subledger::replay(
            certificate,
            &ctx.cert,
            &ctx.units,
            &ctx.historical.schema,
            &ctx.envelopes,
            &ctx.records,
            &ctx.historical.infos,
            &ctx.legs,
            &ctx.historical.visible_migrations,
            &ctx.historical.resolved,
            &rows,
        )?;
        (Some(report), output)
    } else {
        (None, output)
    };
    let (external_feed, output) = if let Some(certificate) = inputs.external_feed {
        let (report, output) = external_feed::replay(
            certificate,
            &ctx.cert,
            &ctx.units,
            &ctx.historical.schema,
            &ctx.envelopes,
            &ctx.records,
            &ctx.historical.infos,
            &ctx.legs,
            &ctx.historical.visible_migrations,
            &ctx.historical.resolved,
            &rows,
            inputs
                .recipient_external_feed
                .and_then(|(_, manifest)| manifest),
        )?;
        (Some(report), output)
    } else {
        (None, output)
    };
    let unit_universe_source = if summary.is_some()
        || native_subledger.is_some()
        || external_feed.is_some()
        || ctx.dimension.is_some() && ctx.major == 2
    {
        "authenticated-registry"
    } else {
        "not-applicable"
    };
    let output_digest = hash_parts(b"fa:report-output:v1", &[&output]);
    let time_selection = ctx.cert.time_selection.take();
    let dimension = ctx.dimension.take();
    let mut verified = ctx.into_report(certificate_digest, output_digest, output);
    verified.summary = summary;
    verified.native_subledger = native_subledger;
    verified.external_feed = external_feed;
    verified.time_selection = time_selection;
    verified.effective_through = through;
    verified.activity = activity;
    verified.periods = periods;
    verified.rows = rows;
    verified.dimension = dimension;
    verified.unit_universe_source = unit_universe_source;
    Ok(verified)
}
