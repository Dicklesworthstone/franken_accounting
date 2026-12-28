//! Dispatch branches for consolidation, regulatory schedule, custom statement,
//! functional, and native statement report verification.

use crate::blake3::hash_parts;

use super::certificate::{Certificate, Selection};
use super::replay::historical_inputs;
use super::{
    ReplayCtx, ReportError, VerifiedReport, consolidation, custom_statement, failed, functional,
    registry, regulatory, statement, statement_diff, statement_trace,
};

pub(super) struct StatementDispatchInputs<'a> {
    pub(super) consolidation_registry: Option<&'a registry::ConsolidationRegistry>,
    pub(super) functional_registry: Option<&'a registry::FunctionalRegistry>,
    pub(super) functional_book: Option<&'a [u8]>,
    pub(super) functional_rates: &'a [([u8; 32], &'a [u8])],
    pub(super) statement_trace: Option<&'a statement_trace::Certificate<'a>>,
    pub(super) statement_diff: Option<&'a statement_diff::Certificate<'a>>,
    pub(super) before_statement: Option<&'a Certificate<'a>>,
    /// The units of each source of a comparison or trace (fa-caud).
    pub(super) source_units: &'a statement_diff::SourceUnits<'a>,
}

pub(super) fn replay_consolidation(
    mut ctx: ReplayCtx<'_>,
    inputs: &StatementDispatchInputs<'_>,
) -> Result<VerifiedReport, ReportError> {
    // A month is one column under its own code; a range (fa-zynl) is its
    // current column and, if asked for, its comparative one.
    let spans: Vec<(String, Vec<String>)> = match &ctx.cert.selection {
        Selection::Consolidation(period) | Selection::DeclaredConsolidation(period) => {
            vec![(period.clone(), vec![period.clone()])]
        }
        Selection::ConsolidationRange(range) => range
            .spans()
            .map(|span| (span.label.clone(), span.periods.clone()))
            .collect(),
        _ => {
            return Err(failed(
                "supported_report",
                "expected consolidation selection",
            ));
        }
    };
    let definitions = inputs
        .consolidation_registry
        .ok_or_else(|| failed("registry_closure", "missing consolidation registries"))?;
    let book = inputs
        .functional_book
        .ok_or_else(|| failed("consolidation_book", "missing Book parameters"))?;
    let amounts = if ctx.cert.functional {
        Some(functional::consolidation_amounts(
            &ctx.cert,
            definitions.functional.as_ref().ok_or_else(|| {
                failed("registry_closure", "missing consolidation valuation laws")
            })?,
            book,
            inputs.functional_rates,
            &ctx.historical.schema,
            &ctx.envelopes,
            &ctx.records,
            &ctx.legs,
            &ctx.historical.infos,
            &ctx.historical.migration_activations,
        )?)
    } else {
        None
    };
    let range = matches!(ctx.cert.selection, Selection::ConsolidationRange(_));
    let columns: Vec<consolidation::Column<'_>> = spans
        .iter()
        .map(|(label, periods)| consolidation::Column {
            label,
            periods,
            range,
        })
        .collect();
    let (mut reports, output) = if range {
        consolidation::replay_range(
            &ctx.cert,
            &columns,
            &ctx.units,
            &definitions.role_types,
            book,
            amounts.as_ref(),
            &ctx.historical.schema,
            &ctx.envelopes,
            &ctx.records,
            &ctx.legs,
            &ctx.historical.infos,
            &ctx.historical.visible_migrations,
        )?
    } else {
        let column = columns
            .first()
            .copied()
            .ok_or_else(|| failed("supported_report", "consolidation has no column"))?;
        let (report, output) = consolidation::replay(
            &ctx.cert,
            column,
            &ctx.units,
            &definitions.role_types,
            book,
            amounts.as_ref(),
            &ctx.historical.schema,
            &ctx.envelopes,
            &ctx.records,
            &ctx.legs,
            &ctx.historical.infos,
            &ctx.historical.visible_migrations,
        )?;
        (vec![report], output)
    };
    if output != ctx.cert.output {
        return Err(failed(
            "report_recomputation",
            "consolidated balances, ownership, eliminations, noncontrolling interests or exact statement bytes differ from independent replay",
        ));
    }
    let (label, periods) = spans
        .into_iter()
        .next()
        .ok_or_else(|| failed("supported_report", "consolidation has no column"))?;
    let (_, through) = ctx.historical.schema.bounds(&periods)?;
    let cert_digest = ctx.cert.digest;
    let output_digest = ctx.cert.output_digest;
    let time_selection = ctx.cert.time_selection.take();
    let mut verified = ctx.into_report(cert_digest, output_digest, output);
    verified.time_selection = time_selection;
    verified.effective_through = Some(through);
    // A month lists its code; a range, the periods its current column folds.
    verified.periods = if range { periods } else { vec![label] };
    let comparative = (reports.len() > 1).then(|| reports.remove(1));
    verified.consolidation = reports.into_iter().next();
    verified.comparative_consolidation = comparative;
    Ok(verified)
}

pub(super) fn replay_regulatory_schedule(
    mut ctx: ReplayCtx<'_>,
) -> Result<VerifiedReport, ReportError> {
    if ctx.certificate_digest != ctx.cert.digest {
        return Err(failed(
            "supported_report",
            "regulatory schedules require their direct native report certificate",
        ));
    }
    let (report, output, activity, periods) = {
        let Selection::RegulatorySchedule(selection) = &ctx.cert.selection else {
            return Err(failed(
                "supported_report",
                "expected regulatory schedule selection",
            ));
        };
        let (report, output) = regulatory::replay(
            selection,
            &ctx.cert.book,
            &ctx.cert.branch,
            ctx.cert.known_at,
            &ctx.units,
            &ctx.historical.schema,
            &ctx.envelopes,
            &ctx.historical.infos,
            &ctx.legs,
            &ctx.historical.visible_migrations,
            &ctx.historical.resolved,
        )?;
        (
            report,
            output,
            selection.source.activity(),
            selection.source.periods.clone(),
        )
    };
    if output != ctx.cert.output {
        return Err(failed(
            "regulatory_schedule_recomputation",
            "regulatory general-ledger projection, exact amounts, historical mappings or canonical output differs from independent replay",
        ));
    }
    let effective_through = Some(report.statement.columns[0].effective_through);
    let cert_digest = ctx.cert.digest;
    let output_digest = ctx.cert.output_digest;
    let time_selection = ctx.cert.time_selection.take();
    let mut verified = ctx.into_report(cert_digest, output_digest, output);
    verified.time_selection = time_selection;
    verified.effective_through = effective_through;
    verified.activity = activity;
    verified.periods = periods;
    verified.regulatory_schedule = Some(report);
    Ok(verified)
}

pub(super) fn replay_custom_statement(
    mut ctx: ReplayCtx<'_>,
    inputs: &StatementDispatchInputs<'_>,
) -> Result<VerifiedReport, ReportError> {
    // Only explicit custom comparison and trace profiles can compose
    // this source; they independently replay its original layout.
    if let Some(trace) = inputs.statement_trace {
        if !trace.custom {
            return Err(failed(
                "supported_report",
                "a custom source requires the matching complete custom trace family",
            ));
        }
    } else if let Some(comparison) = inputs.statement_diff {
        if !comparison.custom || inputs.before_statement.is_none() {
            return Err(failed(
                "supported_report",
                "a custom source requires the matching complete custom comparison family",
            ));
        }
    } else if ctx.certificate_digest != ctx.cert.digest {
        return Err(failed(
            "supported_report",
            "custom statements require their direct report certificate",
        ));
    }
    let valued = if ctx.cert.functional {
        let definitions = inputs
            .functional_registry
            .ok_or_else(|| failed("registry_closure", "missing functional registries"))?;
        let book = inputs
            .functional_book
            .ok_or_else(|| failed("functional_book", "missing Book parameters"))?;
        Some(functional::statement_legs(
            &ctx.cert,
            definitions,
            book,
            inputs.functional_rates,
            &ctx.historical.schema,
            &ctx.envelopes,
            &ctx.records,
            &ctx.legs,
            &ctx.historical.infos,
            &ctx.historical.migration_activations,
        )?)
    } else {
        None
    };
    let (report_units, report_legs, report_unvalued) = match &valued {
        Some(valued) => (
            std::slice::from_ref(&valued.base_unit),
            valued.legs.as_slice(),
            Some(&valued.unvalued),
        ),
        None => (ctx.units.as_slice(), ctx.legs.as_slice(), None),
    };
    let (report, output, activity) = {
        let Selection::CustomStatement(selection) = &ctx.cert.selection else {
            return Err(failed(
                "supported_report",
                "expected custom statement selection",
            ));
        };
        let (report, output) = custom_statement::replay(
            selection,
            &ctx.cert.book,
            &ctx.cert.branch,
            ctx.cert.known_at,
            report_units,
            &ctx.historical.schema,
            &ctx.envelopes,
            &ctx.records,
            &ctx.historical.infos,
            report_legs,
            report_unvalued,
            &ctx.historical.visible_migrations,
            &ctx.historical.resolved,
        )?;
        (report, output, selection.activity())
    };
    if output != ctx.cert.output {
        return Err(failed(
            "custom_statement_recomputation",
            "company statement lines, historical mappings, exact amounts or presentation residuals differ from independent recomputation",
        ));
    }
    let current = report
        .statement
        .columns
        .first()
        .ok_or_else(|| failed("report_selector", "custom statement has no current column"))?;
    let effective_through = Some(current.effective_through);
    let periods = current.periods.clone();
    let (custom_statement, statement_diff, statement_trace, output, output_digest) = if let Some(
        request,
    ) =
        inputs.statement_trace
    {
        let functional_inputs = if ctx.cert.functional {
            Some(statement_trace::FunctionalInputs {
                registry: inputs
                    .functional_registry
                    .ok_or_else(|| failed("registry_closure", "missing functional registries"))?,
                book: inputs
                    .functional_book
                    .ok_or_else(|| failed("functional_book", "missing Book parameters"))?,
                rates: inputs.functional_rates,
            })
        } else {
            None
        };
        let (trace, output) = statement_trace::replay(
            request,
            &ctx.envelopes,
            &ctx.records,
            &ctx.bodies,
            &ctx.legs,
            inputs.source_units,
            functional_inputs,
        )?;
        let output_digest = hash_parts(b"fa:report-output:v1", &[&output]);
        (None, None, Some(trace), output, output_digest)
    } else if let (Some(request), Some(before_certificate)) =
        (inputs.statement_diff, inputs.before_statement)
    {
        let Selection::CustomStatement(before_selection) = &before_certificate.selection else {
            return Err(failed(
                "statement_diff_selection",
                "custom comparison has a noncustom source",
            ));
        };
        let before_bodies = crate::migration_balance::report_bodies_at(
            &ctx.envelopes,
            &ctx.records,
            &ctx.bodies,
            before_certificate.known_at,
        )
        .map_err(|error| failed("migration_visibility", error.to_string()))?;
        let before_inputs = historical_inputs(
            before_certificate,
            &ctx.envelopes,
            &ctx.records,
            &before_bodies,
        )?;
        let earlier_units = inputs
            .source_units
            .units_at(before_certificate, &before_inputs.schema.evolved_units)?;
        let before_valued = if ctx.cert.functional {
            // The later source above checked the complete Rate closure.
            // Project from original historical proposals, then check
            // first use, imports and every retained amount again at the
            // earlier source's own frontier.
            let before_rates = functional::historical_rates(
                inputs.functional_rates,
                &ctx.records,
                &before_inputs.infos,
            )?;
            Some(functional::statement_legs(
                before_certificate,
                inputs
                    .functional_registry
                    .ok_or_else(|| failed("registry_closure", "missing functional registries"))?,
                inputs
                    .functional_book
                    .ok_or_else(|| failed("functional_book", "missing Book parameters"))?,
                &before_rates,
                &before_inputs.schema,
                &ctx.envelopes,
                &ctx.records,
                &ctx.legs,
                &before_inputs.infos,
                &before_inputs.migration_activations,
            )?)
        } else {
            None
        };
        let (before_units, before_legs, before_unvalued) = match &before_valued {
            Some(valued) => (
                std::slice::from_ref(&valued.base_unit),
                valued.legs.as_slice(),
                Some(&valued.unvalued),
            ),
            None => (earlier_units, ctx.legs.as_slice(), None),
        };
        let (before, before_output) = custom_statement::replay(
            before_selection,
            &before_certificate.book,
            &before_certificate.branch,
            before_certificate.known_at,
            before_units,
            &before_inputs.schema,
            &ctx.envelopes,
            &ctx.records,
            &before_inputs.infos,
            before_legs,
            before_unvalued,
            &before_inputs.visible_migrations,
            &before_inputs.resolved,
        )?;
        if before_output != before_certificate.output {
            return Err(failed(
                "custom_statement_recomputation",
                "the earlier custom statement differs from its independently reconstructed historical source",
            ));
        }
        let (comparison, comparison_output) = statement_diff::replay_custom(
            request,
            before_certificate,
            &ctx.cert,
            before,
            &before_output,
            report,
            &output,
        )?;
        let output_digest = hash_parts(b"fa:report-output:v1", &[&comparison_output]);
        (
            None,
            Some(comparison),
            None,
            comparison_output,
            output_digest,
        )
    } else {
        (Some(report), None, None, output, ctx.cert.output_digest)
    };
    let certificate_digest = ctx.certificate_digest;
    let time_selection = ctx.cert.time_selection.take();
    let mut verified = ctx.into_report(certificate_digest, output_digest, output);
    verified.time_selection = time_selection;
    verified.effective_through = effective_through;
    verified.activity = activity;
    verified.periods = periods;
    verified.custom_statement = custom_statement;
    verified.statement_diff = statement_diff;
    verified.statement_trace = statement_trace;
    Ok(verified)
}

pub(super) fn replay_functional(
    mut ctx: ReplayCtx<'_>,
    inputs: &StatementDispatchInputs<'_>,
) -> Result<VerifiedReport, ReportError> {
    let definitions = inputs
        .functional_registry
        .ok_or_else(|| failed("registry_closure", "missing functional registries"))?;
    let book = inputs
        .functional_book
        .ok_or_else(|| failed("functional_book", "missing Book parameters"))?;
    let (functional_trial_balance, functional_statement, output) =
        if let Selection::Statement(selection) = &ctx.cert.selection {
            let (report, output) = functional::replay_statement(
                &ctx.cert,
                selection,
                definitions,
                book,
                inputs.functional_rates,
                &ctx.historical.schema,
                &ctx.envelopes,
                &ctx.records,
                &ctx.legs,
                &ctx.historical.infos,
                &ctx.historical.resolved,
                &ctx.historical.visible_migrations,
                &ctx.historical.migration_activations,
            )?;
            (None, Some(report), output)
        } else {
            let (report, output) = functional::replay(
                &ctx.cert,
                definitions,
                book,
                inputs.functional_rates,
                &ctx.historical.schema,
                ctx.dimension.as_ref(),
                &ctx.historical.dimension_history,
                &ctx.envelopes,
                &ctx.records,
                &ctx.legs,
                &ctx.historical.infos,
                &ctx.historical.releases,
                &ctx.historical.visible_migrations,
                &ctx.historical.migration_activations,
                &ctx.historical.migration_activation_sources,
            )?;
            (Some(report), None, output)
        };
    if output != ctx.cert.output {
        return Err(failed(
            "report_recomputation",
            "functional amounts, statement lines, historical metadata, source commitments or exact canonical bytes differ from independent Rate replay",
        ));
    }
    let (effective_through, activity, periods) = if let Some(report) = &functional_trial_balance {
        (
            report.effective_through,
            report.activity,
            report.periods.clone(),
        )
    } else {
        let report = &functional_statement
            .as_ref()
            .ok_or_else(|| failed("supported_report", "functional report family is absent"))?
            .statement;
        (
            Some(report.columns[0].effective_through),
            report.kind == "IncomeStatement",
            report.columns[0].periods.clone(),
        )
    };
    let (functional_statement, statement_diff, statement_trace, output, output_digest) =
        if let Some(request) = inputs.statement_trace {
            // The final source above authenticates the complete Rate closure
            // before any historical projection is allowed to select from it.
            let (trace, output) = statement_trace::replay(
                request,
                &ctx.envelopes,
                &ctx.records,
                &ctx.bodies,
                &ctx.legs,
                inputs.source_units,
                Some(statement_trace::FunctionalInputs {
                    registry: definitions,
                    book,
                    rates: inputs.functional_rates,
                }),
            )?;
            let output_digest = hash_parts(b"fa:report-output:v1", &[&output]);
            (None, None, Some(trace), output, output_digest)
        } else if let (Some(request), Some(before_certificate)) =
            (inputs.statement_diff, inputs.before_statement)
        {
            let Selection::Statement(before_selection) = &before_certificate.selection else {
                return Err(failed(
                    "supported_report",
                    "functional comparison source is not a statement",
                ));
            };
            let before_bodies = crate::migration_balance::report_bodies_at(
                &ctx.envelopes,
                &ctx.records,
                &ctx.bodies,
                before_certificate.known_at,
            )
            .map_err(|e| failed("migration_visibility", e.to_string()))?;
            let before_inputs = historical_inputs(
                before_certificate,
                &ctx.envelopes,
                &ctx.records,
                &before_bodies,
            )?;
            // A functional statement lists only its base unit, but the
            // earlier source's registry closure is still checked (fa-caud).
            inputs
                .source_units
                .units_at(before_certificate, &before_inputs.schema.evolved_units)?;
            let before_rates = functional::historical_rates(
                inputs.functional_rates,
                &ctx.records,
                &before_inputs.infos,
            )?;
            let (before, before_output) = functional::replay_statement(
                before_certificate,
                before_selection,
                definitions,
                book,
                &before_rates,
                &before_inputs.schema,
                &ctx.envelopes,
                &ctx.records,
                &ctx.legs,
                &before_inputs.infos,
                &before_inputs.resolved,
                &before_inputs.visible_migrations,
                &before_inputs.migration_activations,
            )?;
            if before_output != before_certificate.output {
                return Err(failed(
                    "report_recomputation",
                    "the comparison's earlier functional statement differs from its independently replayed historical source",
                ));
            }
            let after = functional_statement.ok_or_else(|| {
                failed(
                    "supported_report",
                    "functional comparison has no later statement",
                )
            })?;
            let (comparison, output) = statement_diff::replay(
                request,
                before_certificate,
                &ctx.cert,
                before.statement,
                &before_output,
                after.statement,
                &output,
            )?;
            let output_digest = hash_parts(b"fa:report-output:v1", &[&output]);
            (None, Some(comparison), None, output, output_digest)
        } else {
            (
                functional_statement,
                None,
                None,
                output,
                ctx.cert.output_digest,
            )
        };
    let certificate_digest = ctx.certificate_digest;
    let time_selection = ctx.cert.time_selection.take();
    let dimension = ctx.dimension.take();
    let mut verified = ctx.into_report(certificate_digest, output_digest, output);
    verified.time_selection = time_selection;
    verified.effective_through = effective_through;
    verified.activity = activity;
    verified.periods = periods;
    verified.statement_diff = statement_diff;
    verified.dimension = dimension;
    verified.statement_trace = statement_trace;
    verified.functional_trial_balance = functional_trial_balance;
    verified.functional_statement = functional_statement;
    Ok(verified)
}

pub(super) fn replay_native_statement(
    mut ctx: ReplayCtx<'_>,
    inputs: &StatementDispatchInputs<'_>,
) -> Result<VerifiedReport, ReportError> {
    let major = ctx.major;
    let (statement, output, activity, periods) = {
        let Selection::Statement(selection) = &ctx.cert.selection else {
            return Err(failed("supported_report", "expected statement selection"));
        };
        let (statement, output) = statement::replay(
            selection,
            &ctx.cert.book,
            &ctx.cert.branch,
            ctx.cert.known_at,
            &ctx.units,
            &ctx.historical.schema,
            &ctx.envelopes,
            &ctx.historical.infos,
            &ctx.legs,
            None,
            &ctx.historical.visible_migrations,
            &ctx.historical.resolved,
        )
        .map_err(|error| {
            if major == 1 && error.predicate == "registry_closure" {
                failed("statement_units", error.detail)
            } else {
                error
            }
        })?;
        (
            statement,
            output,
            selection.activity(),
            selection.periods.clone(),
        )
    };
    if output != ctx.cert.output {
        return Err(failed(
            "report_recomputation",
            "statement definition, columns, lines, complete mappings or canonical bytes differ from independent replay",
        ));
    }
    let effective_through = Some(statement.columns[0].effective_through);
    let (statement, statement_diff, statement_trace, output, output_digest) = if let Some(request) =
        inputs.statement_trace
    {
        let (trace, output) = statement_trace::replay(
            request,
            &ctx.envelopes,
            &ctx.records,
            &ctx.bodies,
            &ctx.legs,
            inputs.source_units,
            None,
        )?;
        let output_digest = hash_parts(b"fa:report-output:v1", &[&output]);
        (None, None, Some(trace), output, output_digest)
    } else if let (Some(request), Some(before_certificate)) =
        (inputs.statement_diff, inputs.before_statement)
    {
        let Selection::Statement(before_selection) = &before_certificate.selection else {
            return Err(failed(
                "supported_report",
                "comparison source is not a statement",
            ));
        };
        let before_bodies = crate::migration_balance::report_bodies_at(
            &ctx.envelopes,
            &ctx.records,
            &ctx.bodies,
            before_certificate.known_at,
        )
        .map_err(|e| failed("migration_visibility", e.to_string()))?;
        let before_inputs = historical_inputs(
            before_certificate,
            &ctx.envelopes,
            &ctx.records,
            &before_bodies,
        )?;
        // A unit registered after the earlier frontier has no rows on the
        // earlier statement (fa-caud).
        let earlier_units = inputs
            .source_units
            .units_at(before_certificate, &before_inputs.schema.evolved_units)?;
        let (before, before_output) = statement::replay(
            before_selection,
            &before_certificate.book,
            &before_certificate.branch,
            before_certificate.known_at,
            earlier_units,
            &before_inputs.schema,
            &ctx.envelopes,
            &before_inputs.infos,
            &ctx.legs,
            None,
            &before_inputs.visible_migrations,
            &before_inputs.resolved,
        )?;
        if before_output != before_certificate.output {
            return Err(failed(
                "report_recomputation",
                "the comparison's earlier statement differs from its independently replayed historical source",
            ));
        }
        let (comparison, output) = statement_diff::replay(
            request,
            before_certificate,
            &ctx.cert,
            before,
            &before_output,
            statement,
            &output,
        )?;
        let output_digest = hash_parts(b"fa:report-output:v1", &[&output]);
        (None, Some(comparison), None, output, output_digest)
    } else {
        (Some(statement), None, None, output, ctx.cert.output_digest)
    };
    let certificate_digest = ctx.certificate_digest;
    let time_selection = ctx.cert.time_selection.take();
    let mut verified = ctx.into_report(certificate_digest, output_digest, output);
    verified.time_selection = time_selection;
    verified.effective_through = effective_through;
    verified.activity = activity;
    verified.periods = periods;
    verified.statement = statement;
    verified.statement_diff = statement_diff;
    verified.statement_trace = statement_trace;
    verified.unit_universe_source = if major == 2 {
        "authenticated-registry"
    } else {
        "recipient-supplied"
    };
    Ok(verified)
}
