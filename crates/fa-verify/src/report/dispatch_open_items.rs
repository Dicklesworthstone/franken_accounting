//! Dispatch branches for OpenItems-based reports (procedures, lots, due-date
//! aging, effective-date aging, reconciliations, portfolios) and ExplainBalance.

use std::collections::BTreeMap;

use crate::blake3::hash_parts;

use super::certificate::Certificate;
use super::replay::replay_trial_balance;
use super::{
    ExplanationReason, ReplayCtx, ReportError, VerifiedOpenItems, VerifiedProcedure,
    VerifiedReport, aging, due_date, due_date_reconciliation, explain, failed, lots, metadata,
    open_items, portfolio, procedure, reconciliation, registry,
};

pub(super) struct OpenItemsDispatchInputs<'a> {
    pub(super) procedure: Option<&'a procedure::Certificate<'a>>,
    pub(super) procedure_registry: Option<procedure::Registry>,
    pub(super) lots: Option<&'a lots::Certificate<'a>>,
    pub(super) lot_units: Option<&'a registry::LotUnits>,
    pub(super) due_date: Option<&'a due_date::Certificate<'a>>,
    pub(super) due_date_reconciliation: Option<&'a due_date_reconciliation::Certificate<'a>>,
    pub(super) aging: Option<&'a aging::Certificate<'a>>,
    pub(super) portfolio: Option<&'a portfolio::Certificate<'a>>,
    pub(super) reconciliation: Option<&'a reconciliation::Certificate<'a>>,
    pub(super) control: Option<&'a Certificate<'a>>,
}

fn prepare_and_replay_procedure(
    ctx: &ReplayCtx<'_>,
    account_filter: Option<u128>,
    open_items: &VerifiedOpenItems,
    request: &procedure::Certificate<'_>,
    procedure_registry: Option<&mut procedure::Registry>,
) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
    let cert = &ctx.cert;
    let envelopes = &ctx.envelopes;
    let records = &ctx.records;
    let legs = &ctx.legs;
    let units = &ctx.units;
    let schema = &ctx.historical.schema;
    let infos = &ctx.historical.infos;
    let visible_migrations = &ctx.historical.visible_migrations;
    let migration_activations = &ctx.historical.migration_activations;

    let period_transitions = if matches!(
        request.parameters,
        procedure::VerifiedProcedureParameters::PostClosing
            | procedure::VerifiedProcedureParameters::SubsequentEvents { .. }
    ) {
        procedure::period_transitions(&cert.book, envelopes, records, infos)?
    } else {
        BTreeMap::new()
    };
    let mut intercompany = request
        .parameters
        .is_intercompany()
        .then(procedure::intercompany::Context::default);
    let cash_flow = if matches!(
        request.parameters,
        procedure::VerifiedProcedureParameters::CashFlowSolvency { .. }
    ) {
        Some(procedure::cash_flow_solvency::Context::from_source(
            cert.book,
            cert.known_at,
            envelopes,
            records,
        )?)
    } else {
        None
    };
    let valuations = if matches!(
        request.parameters,
        procedure::VerifiedProcedureParameters::BalanceSheetSolvency { .. }
    ) {
        let mut context = procedure::valuation::Context::from_source(
            cert.book,
            cert.known_at,
            schema,
            envelopes,
            records,
        )?;
        // Decode the complete original recorded prefix, before
        // migration visibility, effective cutoffs or liveness pruning.
        // A later checkpoint declaration cannot change this frontier.
        for info in infos.values() {
            context.capture(
                info.identity,
                info.principal,
                info.valuation_terms,
                &info.evidence,
            )?;
        }
        context.bind_instruments(infos.iter().filter_map(|(&index, info)| match info.schema {
            Some((6, body)) => Some((envelopes[index].book_id, envelopes[index].branch_id, body)),
            _ => None,
        }))?;
        Some(context)
    } else {
        None
    };
    let mut tracing = request
        .parameters
        .uses_leg_entities()
        .then(|| procedure::TraceContext {
            account_normal_balances: schema
                .accounts
                .iter()
                .map(|(&identity, account)| (identity, account.normal_balance))
                .collect(),
            entries: BTreeMap::new(),
            unit_predecessors: schema
                .evolved_units
                .iter()
                .filter_map(|(&id, unit)| {
                    unit.supersedes
                        .as_ref()
                        .map(|cutover| (id, cutover.previous_unit_id))
                })
                .collect(),
            investors: request
                .parameters
                .is_investor()
                .then(procedure::ponzi::Context::default),
            paid: request
                .parameters
                .is_party_graph()
                .then(procedure::party_graph::Context::default),
            cash_flow,
            valuations,
        });
    if let Some(investors) = tracing
        .as_mut()
        .and_then(|context| context.investors.as_mut())
    {
        for info in infos.values() {
            if let Some((5, body)) = info.schema {
                investors.declare(&cert.book, body)?;
            }
        }
    }
    if let Some(parties) = tracing.as_mut().and_then(|context| context.paid.as_mut()) {
        for info in infos.values() {
            if let Some((5, body)) = info.schema {
                parties.declare(&cert.book, body)?;
            }
        }
    }
    let mut leg_parties = BTreeMap::new();
    let mut entry_facts = BTreeMap::new();
    let entries = infos
        .iter()
        .filter(|(index, _)| {
            envelopes[**index].class != 12 || visible_migrations.contains(&(**index as u64))
        })
        .map(|(&index, info)| {
            let period = if matches!(
                request.parameters,
                procedure::VerifiedProcedureParameters::PeriodEndTiming { .. }
                    | procedure::VerifiedProcedureParameters::Weekend
                    | procedure::VerifiedProcedureParameters::PostClosing
                    | procedure::VerifiedProcedureParameters::PeriodBoundary
                    | procedure::VerifiedProcedureParameters::UnrecordedLiabilities { .. }
                    | procedure::VerifiedProcedureParameters::GraphRoundTrips { .. }
                    | procedure::VerifiedProcedureParameters::LargeRoundReversals { .. }
                    | procedure::VerifiedProcedureParameters::ReversalPatterns
                    | procedure::VerifiedProcedureParameters::SubsequentEvents { .. }
            ) && (!legs[index].is_empty()
                || (matches!(
                    request.parameters,
                    procedure::VerifiedProcedureParameters::SubsequentEvents { .. }
                ) && period_transitions.contains_key(&index)))
            {
                let effective = envelopes[index].effective_day.ok_or_else(|| {
                    failed(
                        "procedure_period",
                        "period-bearing entry has no effective date",
                    )
                })?;
                let code = schema.entry_period(info, effective)?;
                let (_, end, _, _) = schema.period_state(&code).ok_or_else(|| {
                    failed("procedure_period", "authenticated entry period is absent")
                })?;
                Some(procedure::EntryPeriod {
                    code,
                    effective,
                    end,
                    document: if request.parameters
                        == procedure::VerifiedProcedureParameters::Weekend
                    {
                        info.document_date.map(|date| procedure::DocumentPeriod {
                            date,
                            code: None,
                            end: None,
                        })
                    } else if matches!(
                        request.parameters,
                        procedure::VerifiedProcedureParameters::PeriodBoundary
                            | procedure::VerifiedProcedureParameters::UnrecordedLiabilities { .. }
                    ) {
                        info.document_date
                            .map(|date| -> Result<_, ReportError> {
                                let code = if matches!(
                                    request.parameters,
                                    procedure::VerifiedProcedureParameters::UnrecordedLiabilities { .. }
                                ) && date >= effective
                                {
                                    None
                                } else {
                                    schema.document_period(info.period, date)?
                                };
                                let end = code.as_deref().and_then(|code| {
                                    schema.period_state(code).map(|(_, end, _, _)| end)
                                });
                                Ok(procedure::DocumentPeriod { date, code, end })
                            })
                            .transpose()?
                    } else {
                        None
                    },
                })
            } else {
                None
            };
            let details =
                crate::envelope::proposal_leg_details(&records[index].1[..records[index].0])?;
            if request.parameters.is_override_jet() {
                entry_facts.insert(
                    info.identity,
                    procedure::EntryFacts {
                        principal: info.principal,
                        origin: info.origin,
                    },
                );
            }
            if request.parameters.is_number_analytics() {
                leg_parties.insert(
                    info.identity,
                    details
                        .iter()
                        .map(|leg| {
                            leg.dimensions
                                .iter()
                                .find(|(kind, _)| *kind == 12)
                                .map(|(_, party)| *party)
                        })
                        .collect(),
                );
            }
            if let Some(context) = &mut intercompany {
                let period = if legs[index].is_empty() {
                    String::new()
                } else {
                    let effective = envelopes[index].effective_day.ok_or_else(|| {
                        failed(
                            "procedure_period",
                            "intercompany posting has no effective date",
                        )
                    })?;
                    schema.entry_period(info, effective)?
                };
                let period_declared = schema.period_state(&period).is_some();
                context.capture(
                    info.identity,
                    info.intercompany_pairs,
                    details.clone(),
                    period,
                    period_declared,
                )?;
            }
            if let Some(context) = &mut tracing {
                if let Some(maturity) = &mut context.cash_flow {
                    maturity.capture(
                        info.identity,
                        info.obligation_maturity,
                        &details,
                        &info.evidence,
                    )?;
                }
                if let Some(parties) = &mut context.paid {
                    parties.legs.insert(
                        info.identity,
                        details
                            .iter()
                            .map(|leg| {
                                leg.dimensions
                                    .iter()
                                    .filter(|(kind, _)| *kind == 12)
                                    .map(|(_, party)| *party)
                                    .collect()
                            })
                            .collect(),
                    );
                }
                if let Some(investors) = &mut context.investors {
                    investors.legs.insert(
                        info.identity,
                        details
                            .iter()
                            .map(|leg| {
                                leg.dimensions
                                    .iter()
                                    .filter(|(kind, _)| *kind == 12)
                                    .map(|(_, party)| *party)
                                    .collect()
                            })
                            .collect(),
                    );
                }
                context.entries.insert(
                    info.identity,
                    procedure::TraceEntryFacts {
                        entities: details
                            .iter()
                            .map(|leg| {
                                leg.dimensions
                                    .iter()
                                    .filter(|(kind, _)| *kind == 1)
                                    .map(|(_, entity)| *entity)
                                    .collect()
                            })
                            .collect(),
                        evidence: info.evidence.iter().map(|(oid, _, _)| *oid).collect(),
                    },
                );
            }
            Ok(procedure::Entry {
                identity: info.identity,
                digest: envelopes[index].record_digest,
                recorded_at: envelopes[index].commit_seq,
                effective: envelopes[index].effective_day,
                class: envelopes[index].class,
                legs: legs[index]
                    .iter()
                    .map(|leg| (leg.unit, leg.mantissa))
                    .collect(),
                leg_accounts: legs[index]
                    .iter()
                    .map(|leg| (leg.account, leg.debit))
                    .collect(),
                supersession: info.supersession.clone(),
                settlements: details
                    .into_iter()
                    .flat_map(|leg| {
                        leg.settlements
                            .into_iter()
                            .map(|reference| (reference.target, reference.digest))
                    })
                    .collect(),
                period,
                transition: period_transitions.get(&index).cloned(),
            })
        })
        .collect::<Result<Vec<_>, ReportError>>()?;
    let definitions = procedure_registry
        .ok_or_else(|| failed("registry_closure", "procedure registries are absent"))?;
    if request.parameters.is_benford()
        || request.parameters.is_number_analytics()
        || request.parameters.is_override_jet()
        || request.parameters.is_account_screen()
        || request.parameters.is_balance_screen()
        || request.parameters.is_temporal_graph()
        || request.parameters.is_investor()
        || request.parameters.is_intercompany()
        || matches!(
            request.parameters,
            procedure::VerifiedProcedureParameters::UnusualAccounts { .. }
                | procedure::VerifiedProcedureParameters::UnrecordedLiabilities { .. }
                | procedure::VerifiedProcedureParameters::GraphRoundTrips { .. }
        )
    {
        definitions.account_types = schema
            .accounts
            .iter()
            .map(|(&identity, account)| (identity, account.account_type))
            .collect();
    }
    definitions.trace = tracing;
    definitions.leg_parties = leg_parties;
    definitions.entry_facts = entry_facts;
    if request.parameters.is_account_screen()
        || request.parameters.is_balance_screen()
        || request.parameters.is_investor()
        || request.parameters.is_intercompany()
    {
        let chart = metadata::declared_chart(
            envelopes
                .iter()
                .zip(records)
                .map(|(envelope, (length, payload))| (envelope, &payload[..*length])),
            &cert.book,
            cert.known_at,
        )?;
        for (identity, account) in chart {
            definitions.account_codes.insert(identity, account.code);
            definitions
                .account_roles
                .insert(identity, account.roles.into_iter().collect());
        }
    }
    if matches!(
        request.parameters,
        procedure::VerifiedProcedureParameters::OpenItemsAging { .. }
    ) {
        let cutoff = request.effective_through.ok_or_else(|| {
            failed(
                "procedure_selection",
                "open-item aging requires an effective cutoff",
            )
        })?;
        definitions.open_items = Some(
            open_items::replay_as_of(
                cert.known_at,
                account_filter,
                cutoff,
                units,
                schema,
                envelopes,
                infos,
                legs,
                records,
                visible_migrations,
                migration_activations,
            )?
            .items,
        );
    }
    if matches!(
        request.parameters,
        procedure::VerifiedProcedureParameters::SuspenseAging { .. }
    ) {
        definitions.open_items = Some(match request.effective_through {
            Some(cutoff) => {
                open_items::replay_as_of(
                    cert.known_at,
                    account_filter,
                    cutoff,
                    units,
                    schema,
                    envelopes,
                    infos,
                    legs,
                    records,
                    visible_migrations,
                    migration_activations,
                )?
                .items
            }
            None => open_items.items.clone(),
        });
    }
    let key_names = procedure::replacement_key_names(
        infos
            .values()
            .map(|info| (info.identity, info.legacy_identity)),
    );
    procedure::refuse_key_named_references(&entries, &key_names)?;
    let calibration_receipts = || {
        procedure::calibration::ReceiptIndex::from_source(
            cert.book,
            cert.known_at,
            envelopes,
            records,
        )
    };
    if let Some(context) = &intercompany {
        procedure::replay_intercompany_with_receipts(
            request,
            cert.book,
            cert.known_at,
            entries,
            definitions,
            context,
            &calibration_receipts,
        )
    } else {
        procedure::replay_with_receipts(
            request,
            cert.book,
            cert.known_at,
            entries,
            definitions,
            &calibration_receipts,
        )
    }
}

pub(super) fn replay_open_items_family(
    mut ctx: ReplayCtx<'_>,
    account_filter: Option<u128>,
    mut inputs: OpenItemsDispatchInputs<'_>,
) -> Result<VerifiedReport, ReportError> {
    let (open_items, output) = open_items::replay(
        ctx.cert.known_at,
        account_filter,
        &ctx.units,
        &ctx.historical.schema,
        &ctx.envelopes,
        &ctx.historical.infos,
        &ctx.legs,
        &ctx.records,
        &ctx.historical.visible_migrations,
        &ctx.historical.migration_activations,
    )?;
    if output != ctx.cert.output {
        return Err(failed(
            "report_recomputation",
            "open-item amounts, complete application history, account metadata or canonical bytes differ from independent replay",
        ));
    }
    let (verified_procedure, output) = if let Some(request) = inputs.procedure {
        let (verified, output) = prepare_and_replay_procedure(
            &ctx,
            account_filter,
            &open_items,
            request,
            inputs.procedure_registry.as_mut(),
        )?;
        (Some(verified), output)
    } else {
        (None, output)
    };
    let certificate_digest = ctx.certificate_digest;
    if let Some(request) = inputs.lots {
        // The authenticated source retains these exact bytes already.
        drop(output);
        let account = account_filter
            .ok_or_else(|| failed("lots_profile", "lot source requires one selected account"))?;
        open_items::posting_account(account, &ctx.historical.schema, "lots_profile")?;
        let units_profile = inputs
            .lot_units
            .ok_or_else(|| failed("registry_closure", "lot unit definitions are absent"))?;
        let history = lots::check_history(
            account,
            request.base_unit,
            units_profile,
            &ctx.envelopes,
            &ctx.historical.infos,
            &ctx.legs,
            &ctx.records,
            &ctx.historical.visible_migrations,
        )?;
        let snapshot = match request.effective_through {
            Some(cutoff) => {
                // The complete source has passed. Release its item and
                // application vectors before allocating the date view.
                drop(open_items);
                open_items::replay_as_of(
                    ctx.cert.known_at,
                    account_filter,
                    cutoff,
                    &ctx.units,
                    &ctx.historical.schema,
                    &ctx.envelopes,
                    &ctx.historical.infos,
                    &ctx.legs,
                    &ctx.records,
                    &ctx.historical.visible_migrations,
                    &ctx.historical.migration_activations,
                )?
            }
            None => open_items,
        };
        let (report, output) = lots::replay(
            request,
            ctx.cert.book,
            ctx.cert.known_at,
            ctx.cert.digest,
            snapshot,
            &history,
        )?;
        let output_digest = hash_parts(b"fa:report-output:v1", &[&output]);
        let mut verified = ctx.into_report(certificate_digest, output_digest, output);
        verified.effective_through = request.effective_through;
        verified.lots = Some(report);
        return Ok(verified);
    }
    if let Some(request) = inputs.due_date {
        let historical = open_items::replay_as_of(
            ctx.cert.known_at,
            account_filter,
            request.effective_through,
            &ctx.units,
            &ctx.historical.schema,
            &ctx.envelopes,
            &ctx.historical.infos,
            &ctx.legs,
            &ctx.records,
            &ctx.historical.visible_migrations,
            &ctx.historical.migration_activations,
        )?;
        let (report, output) = due_date::replay(
            request,
            ctx.cert.book,
            ctx.cert.known_at,
            ctx.cert.digest,
            historical,
            &ctx.historical.infos,
            &ctx.legs,
        )?;
        if let (Some(comparison_certificate), Some(control_certificate)) =
            (inputs.due_date_reconciliation, inputs.control)
        {
            let account = open_items::posting_account(
                account_filter.ok_or_else(|| {
                    failed("reconciliation_selection", "missing selected account")
                })?,
                &ctx.historical.schema,
                "reconciliation_selection",
            )?;
            let control = replay_trial_balance(
                control_certificate,
                &ctx.historical.schema,
                None,
                &ctx.historical.dimension_history,
                &ctx.envelopes,
                &ctx.records,
                &ctx.legs,
                &ctx.historical.infos,
                &ctx.historical.resolved,
                &ctx.historical.visible_migrations,
            )?;
            let (comparison, output) = due_date_reconciliation::replay(
                comparison_certificate,
                request.digest,
                control_certificate.digest,
                account,
                report,
                control.rows,
                &ctx.units,
            )?;
            let output_digest = hash_parts(b"fa:report-output:v1", &[&output]);
            let mut verified = ctx.into_report(certificate_digest, output_digest, output);
            verified.effective_through = Some(comparison.effective_through);
            verified.periods = control.periods;
            verified.due_date_aging_reconciliation = Some(comparison);
            return Ok(verified);
        }
        let output_digest = hash_parts(b"fa:report-output:v1", &[&output]);
        let mut verified = ctx.into_report(certificate_digest, output_digest, output);
        verified.effective_through = Some(report.effective_through);
        verified.due_date_aging = Some(report);
        return Ok(verified);
    }
    if let Some(aging_certificate) = inputs.aging {
        let historical = open_items::replay_as_of(
            ctx.cert.known_at,
            account_filter,
            aging_certificate.effective_through,
            &ctx.units,
            &ctx.historical.schema,
            &ctx.envelopes,
            &ctx.historical.infos,
            &ctx.legs,
            &ctx.records,
            &ctx.historical.visible_migrations,
            &ctx.historical.migration_activations,
        )?;
        let (aging, output) = aging::replay(
            aging_certificate,
            ctx.cert.book,
            ctx.cert.known_at,
            ctx.cert.digest,
            historical,
        )?;
        if let (Some(portfolio_certificate), Some(control_certificate)) =
            (inputs.portfolio, inputs.control)
        {
            let control = replay_trial_balance(
                control_certificate,
                &ctx.historical.schema,
                None,
                &ctx.historical.dimension_history,
                &ctx.envelopes,
                &ctx.records,
                &ctx.legs,
                &ctx.historical.infos,
                &ctx.historical.resolved,
                &ctx.historical.visible_migrations,
            )?;
            let (comparison, output) = portfolio::replay(
                portfolio_certificate,
                aging_certificate,
                control_certificate.digest,
                &ctx.historical.schema,
                aging,
                control.rows,
                &ctx.units,
            )?;
            let output_digest = hash_parts(b"fa:report-output:v1", &[&output]);
            let mut verified = ctx.into_report(certificate_digest, output_digest, output);
            verified.effective_through = Some(comparison.effective_through);
            verified.periods = control.periods;
            verified.aging_portfolio = Some(comparison);
            return Ok(verified);
        }
        if let (Some(reconciliation_certificate), Some(control_certificate)) =
            (inputs.reconciliation, inputs.control)
        {
            let account = open_items::posting_account(
                account_filter.ok_or_else(|| {
                    failed("reconciliation_selection", "missing selected account")
                })?,
                &ctx.historical.schema,
                "reconciliation_selection",
            )?;
            let control = replay_trial_balance(
                control_certificate,
                &ctx.historical.schema,
                None,
                &ctx.historical.dimension_history,
                &ctx.envelopes,
                &ctx.records,
                &ctx.legs,
                &ctx.historical.infos,
                &ctx.historical.resolved,
                &ctx.historical.visible_migrations,
            )?;
            let (comparison, output) = reconciliation::replay(
                reconciliation_certificate,
                aging_certificate.digest,
                control_certificate.digest,
                account,
                aging,
                control.rows,
                &ctx.units,
            )?;
            let output_digest = hash_parts(b"fa:report-output:v1", &[&output]);
            let mut verified = ctx.into_report(certificate_digest, output_digest, output);
            verified.effective_through = Some(comparison.effective_through);
            verified.periods = control.periods;
            verified.aging_reconciliation = Some(comparison);
            return Ok(verified);
        }
        let output_digest = hash_parts(b"fa:report-output:v1", &[&output]);
        let mut verified = ctx.into_report(certificate_digest, output_digest, output);
        verified.effective_through = Some(aging.effective_through);
        verified.aging = Some(aging);
        return Ok(verified);
    }
    let output_digest = hash_parts(b"fa:report-output:v1", &[&output]);
    let time_selection = ctx.cert.time_selection.take();
    let effective_through = verified_procedure
        .as_ref()
        .and_then(|run| run.effective_through);
    let mut verified = ctx.into_report(certificate_digest, output_digest, output);
    verified.time_selection = time_selection;
    verified.effective_through = effective_through;
    verified.open_items = if verified_procedure.is_none() {
        Some(open_items)
    } else {
        None
    };
    verified.procedure = verified_procedure;
    Ok(verified)
}

pub(super) fn replay_explain_balance(
    mut ctx: ReplayCtx<'_>,
    account: u128,
    period: String,
    supersession_reasons: &BTreeMap<u16, ExplanationReason>,
) -> Result<VerifiedReport, ReportError> {
    let (explanation, output) = explain::replay(
        ctx.cert.known_at,
        account,
        &period,
        &ctx.units,
        supersession_reasons,
        &ctx.historical.schema,
        &ctx.envelopes,
        &ctx.historical.infos,
        &ctx.legs,
        &ctx.historical.visible_migrations,
        &ctx.historical.migration_activations,
        &ctx.historical.releases,
    )?;
    if output != ctx.cert.output {
        return Err(failed(
            "report_recomputation",
            "balance explanation cells, whole-period commitment, provenance or complete history differ from independent replay",
        ));
    }
    let cert_digest = ctx.cert.digest;
    let output_digest = ctx.cert.output_digest;
    let time_selection = ctx.cert.time_selection.take();
    let mut verified = ctx.into_report(cert_digest, output_digest, output);
    verified.time_selection = time_selection;
    verified.periods = vec![period];
    verified.explanation = Some(explanation);
    Ok(verified)
}
