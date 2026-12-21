//! `fa gl detail|roll-forward|aging|cash-flow|lots` (plan §5.6–§5.7, §6.5, §15.3).

use fa::aging::portfolio::{AgingAccountScope, AgingPortfolioRequest};
use fa::{
    AgingBuckets, AgingReconciliationRequest, Book, BookError, CashFlowSection,
    IndirectCashFlowRequest, RollForwardRequest,
};
use fa_journal::{Capability, Refusal, exit};
use fa_model::{AccountType, account_vid};
use fa_money::{Amount, Side};
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::json::{Json, obj, s};
use crate::notary;

use super::{
    BookRef, BookSource, Ctx, Fail, Files, Out, ParsedCashFlowSplits, ReadSource,
    cash_flow_activity_name, cash_flow_split_rows_json, general_ledger_presentation,
    gl_certificate_preflight, gl_known_at, hex, known_at_flag, known_at_read_flag,
    parse_cash_flow_definition, parse_cash_flow_rules_policy, parse_cash_flow_splits,
    parse_gl_scope, parse_indirect_cash_flow_basis, parse_indirect_cash_flow_definition, parse_vid,
    plan_dimensions_json, registered_unit_code, render_amount, render_general_ledger, unhandled,
    units_at_known_at, usage, validate_cash_flow_policy_fields,
    validate_cash_flow_rules_policy_fields, validate_cash_flow_split_policy_fields,
};

fn aging_bands_json(bands: &[fa::AgingBand]) -> Vec<Json> {
    bands
        .iter()
        .map(|b| {
            obj(vec![
                ("lower_inclusive", Json::Int(i128::from(b.lower_inclusive))),
                (
                    "upper_inclusive",
                    b.upper_inclusive
                        .map_or(Json::Null, |u| Json::Int(i128::from(u))),
                ),
            ])
        })
        .collect()
}

/// One row per native unit, shared by the single-leaf and portfolio events.
fn aging_reconciliation_rows(
    rec: &fa::AgingReconciliation,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<Json>, Fail> {
    aging_comparison_rows(rec.rows(), units)
}

fn aging_comparison_rows(
    rows: &[fa::AgingReconciliationRow],
    units: &fa_money::UnitRegistry,
) -> Result<Vec<Json>, Fail> {
    rows.iter()
        .map(|r| {
            let unit_code = registered_unit_code(fa_money::UnitId(r.unit_id), units)?.to_string();
            let fmt = |m: i128| render_amount(Amount::new(fa_money::UnitId(r.unit_id), m), units);
            Ok(obj(vec![
                ("unit", s(&unit_code)),
                ("posted_debits", s(fmt(r.posted_debits)?)),
                ("posted_credits", s(fmt(r.posted_credits)?)),
                ("pending_debits", s(fmt(r.pending_debits)?)),
                ("pending_credits", s(fmt(r.pending_credits)?)),
                ("open_debits", s(fmt(r.open_debits)?)),
                ("open_credits", s(fmt(r.open_credits)?)),
                ("open_item_count", Json::Int(i128::from(r.open_item_count))),
                ("posted_net", s(fmt(r.posted_net)?)),
                ("open_net", s(fmt(r.open_net)?)),
                ("difference", s(fmt(r.difference)?)),
            ]))
        })
        .collect()
}

const AGING_SOURCES_EXAMPLE: &str = "fa gl aging --from-source C:<open-items-oid> --as-of YYYY-MM-DD --certify --json, or fa gl aging --reconcile --account <code> --as-of YYYY-MM-DD --as-known-at <seq> --aging-certificate C:<oid> --control-certificate C:<tb-as-of-oid> --certify --json";

/// `--from-source`, then the `--aging-certificate`/`--control-certificate` pair.
type AgingSources<'a> = (Option<&'a str>, Option<(&'a str, &'a str)>);

/// `gl aging` from saved certificates: `--from-source` ages one retained
/// open-items certificate; `--aging-certificate` with `--control-certificate`
/// reconciles (one leaf or a portfolio) from retained aging and as-of trial
/// balance certificates. The other flags state the recipient's question, and
/// each source is reused byte-for-byte, so each form certifies.
fn aging_source_flags(
    args: &Args,
    certify: bool,
    reconcile: bool,
) -> Result<AgingSources<'_>, Fail> {
    for flag in [
        "--from-source",
        "--aging-certificate",
        "--control-certificate",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("{flag} may be supplied only once"),
                AGING_SOURCES_EXAMPLE,
            ));
        }
    }
    let from_source = args.flag("--from-source");
    let saved_pair = match (
        args.flag("--aging-certificate"),
        args.flag("--control-certificate"),
    ) {
        (None, None) => None,
        (Some(aging), Some(control)) => Some((aging, control)),
        _ => {
            return Err(usage(
                "a reconciliation from saved sources needs both --aging-certificate and --control-certificate",
                AGING_SOURCES_EXAMPLE,
            ));
        }
    };
    if from_source.is_none() && saved_pair.is_none() {
        return Ok((None, None));
    }
    if !certify {
        return Err(usage(
            "aging from saved certificates retains a new certificate over them; add --certify or --certificate-out",
            AGING_SOURCES_EXAMPLE,
        ));
    }
    if from_source.is_some() && (reconcile || saved_pair.is_some()) {
        return Err(usage(
            "--from-source ages one saved open-items certificate; a reconciliation takes --aging-certificate and --control-certificate",
            AGING_SOURCES_EXAMPLE,
        ));
    }
    if saved_pair.is_some() && !reconcile {
        return Err(usage(
            "--aging-certificate and --control-certificate are the sources of --reconcile",
            AGING_SOURCES_EXAMPLE,
        ));
    }
    if from_source.is_some() && args.flag("--as-known-at").is_some() {
        return Err(usage(
            "--from-source fixes the recorded prefix; --as-known-at does not select it",
            AGING_SOURCES_EXAMPLE,
        ));
    }
    if saved_pair.is_some()
        && args
            .flag("--as-known-at")
            .and_then(|seq| seq.parse::<u64>().ok())
            .is_none()
    {
        return Err(usage(
            "a reconciliation from saved sources states the recipient's fixed --as-known-at <seq>, never HEAD or an instant",
            AGING_SOURCES_EXAMPLE,
        ));
    }
    if saved_pair == Some(("-", "-")) {
        return Err(usage(
            "only one certificate can arrive on stdin",
            "pass the other certificate as its C:<oid> or its saved file",
        ));
    }
    Ok((from_source, saved_pair))
}

/// Render the original contractual-maturity result, including replayed reports.
pub(crate) fn render_due_date_aging(
    out: &Out,
    book: &impl ReadSource,
    capability: &Capability,
    aging: &fa::DueDateAging,
    digest: Option<&str>,
) -> Result<(), Fail> {
    out.known_at(aging.known_at);
    out.effective(format!("as-of:{}", aging.effective_through));
    let units = units_at_known_at(book.book(), aging.known_at);
    let units = units.as_ref();
    let accounts_by_vid: std::collections::BTreeMap<VId, String> = book
        .report_accounts_at(aging.known_at, capability)?
        .into_iter()
        .map(|r| (r.vid, r.code))
        .collect();
    if let Some(acc) = aging.account
        && !accounts_by_vid.contains_key(&acc)
    {
        return Err(
            BookError::Registers(fa_registers::RegisterError::InvalidSelection(format!(
                "unknown account {:032x} at sequence {}",
                acc.0, aging.known_at.0
            )))
            .into(),
        );
    }
    let code_of = |vid: VId| -> Result<&str, Fail> {
        accounts_by_vid
            .get(&vid)
            .map(String::as_str)
            .ok_or_else(|| Fail::Internal(format!("aging omits account {:032x}", vid.0)))
    };
    // The fields an open item shows in either list, with its whole open amount.
    let item_fields = |i: &fa_registers::OpenItem, open_key: &'static str| {
        let fmt = |m: i128| render_amount(Amount::new(fa_money::UnitId(i.unit_id), m), units);
        Ok::<_, Fail>(vec![
            ("entry", s(format!("{:032x}", i.entry.0))),
            ("ordinal", Json::Int(i128::from(i.ordinal))),
            ("account", s(code_of(i.account)?)),
            (
                "side",
                s(if i.side == Side::Debit {
                    "debit"
                } else {
                    "credit"
                }),
            ),
            ("effective_date", s(i.effective_date.render())),
            ("recorded_at", Json::Int(i128::from(i.recorded_at.0))),
            ("original", s(fmt(i.original)?)),
            ("applied", s(fmt(i.applied)?)),
            ("applied_out", s(fmt(i.applied_out)?)),
            (open_key, s(fmt(i.open)?)),
        ])
    };
    let totals_json = |totals: &[fa::AgingTotal]| {
        totals
            .iter()
            .map(|t| {
                let fmt =
                    |m: i128| render_amount(Amount::new(fa_money::UnitId(t.unit_id), m), units);
                Ok(obj(vec![
                    ("account", s(code_of(t.account)?)),
                    (
                        "unit",
                        s(registered_unit_code(fa_money::UnitId(t.unit_id), units)?),
                    ),
                    ("debits", s(fmt(t.amounts.debits)?)),
                    ("credits", s(fmt(t.amounts.credits)?)),
                    ("item_count", Json::Int(i128::from(t.amounts.item_count))),
                ]))
            })
            .collect::<Result<Vec<Json>, Fail>>()
    };
    let bands: Vec<Json> = aging
        .bands
        .iter()
        .map(|b| {
            obj(vec![
                ("lower_inclusive", Json::Int(i128::from(b.lower_inclusive))),
                (
                    "upper_inclusive",
                    b.upper_inclusive
                        .map_or(Json::Null, |u| Json::Int(i128::from(u))),
                ),
            ])
        })
        .collect();
    let items: Vec<Json> = aging
        .items
        .iter()
        .map(|part| {
            let mut fields = item_fields(&part.item, "item_open")?;
            fields.extend([
                ("due_date", s(part.due_date.render())),
                (
                    "open",
                    s(render_amount(
                        Amount::new(fa_money::UnitId(part.item.unit_id), part.open),
                        units,
                    )?),
                ),
                ("days_past_due", Json::Int(i128::from(part.days_past_due))),
                ("bucket", Json::Int(part.bucket as i128)),
            ]);
            Ok(obj(fields))
        })
        .collect::<Result<_, Fail>>()?;
    let unscheduled: Vec<Json> = aging
        .unscheduled
        .iter()
        .map(|row| {
            let mut fields = item_fields(&row.item, "open")?;
            let (reason, code) = match row.reason {
                fa::Unscheduled::NoTerms => ("no_terms", Json::Null),
                fa::Unscheduled::MissingMaturity => ("missing_maturity", Json::Null),
                fa::Unscheduled::Disputed { reason_code } => {
                    ("disputed", Json::Int(i128::from(reason_code)))
                }
            };
            fields.extend([("reason", s(reason)), ("reason_code", code)]);
            Ok(obj(fields))
        })
        .collect::<Result<_, Fail>>()?;
    let cells: Vec<Json> = aging
        .cells
        .iter()
        .map(|c| {
            let fmt = |m: i128| render_amount(Amount::new(fa_money::UnitId(c.unit_id), m), units);
            Ok(obj(vec![
                ("account", s(code_of(c.account)?)),
                (
                    "unit",
                    s(registered_unit_code(fa_money::UnitId(c.unit_id), units)?),
                ),
                ("bucket", Json::Int(c.bucket as i128)),
                ("debits", s(fmt(c.amounts.debits)?)),
                ("credits", s(fmt(c.amounts.credits)?)),
                ("item_count", Json::Int(i128::from(c.amounts.item_count))),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    let human = format!(
        "due-date aging through {}: {} scheduled part(s) across {} cell(s); {} open item(s) without contractual terms",
        aging.effective_through.render(),
        aging.items.len(),
        aging.cells.len(),
        aging.unscheduled.len()
    );
    out.event_with_certificate(
        "due_date_aging",
        vec![
            (
                "account",
                aging
                    .account
                    .map(code_of)
                    .transpose()?
                    .map_or(Json::Null, s),
            ),
            ("known_at", Json::Int(i128::from(aging.known_at.0))),
            ("effective_through", s(aging.effective_through.render())),
            ("bands", Json::Arr(bands)),
            ("items", Json::Arr(items)),
            ("cells", Json::Arr(cells)),
            ("totals", Json::Arr(totals_json(&aging.totals)?)),
            ("unscheduled", Json::Arr(unscheduled)),
            (
                "unscheduled_totals",
                Json::Arr(totals_json(&aging.unscheduled_totals)?),
            ),
        ],
        &human,
        digest,
    );
    Ok(())
}

/// Contractual aging retains its scheduled installments and explicitly
/// unscheduled amounts alongside the exact control-account comparison.
#[allow(clippy::too_many_arguments)]
fn gl_due_date_aging_reconciliation(
    out: &Out,
    files: &Files,
    args: &Args,
    book: &mut BookRef<'_>,
    who: VId,
    capability: &Capability,
    certify: bool,
    mut request: AgingReconciliationRequest,
    saved: Option<(&str, &str)>,
) -> Result<(), Fail> {
    let (report, artifact) = if let Some((aging_value, control_value)) = saved {
        let aging = notary::certificate_input(
            book,
            files,
            "--aging-certificate",
            aging_value,
            who,
            capability,
            fa::DueDateAgingCertificate::decode,
        )?;
        let control = notary::certificate_input(
            book,
            files,
            "--control-certificate",
            control_value,
            who,
            capability,
            fa::ReportCertificate::decode,
        )?;
        let prefix = aging.source().known_at.min(control.known_at);
        book.prepare_report_history(who, capability, Some(prefix))??;
        let certified = book.certify_due_date_aging_reconciliation_from_sources(
            who, capability, &aging, &control, &request,
        )??;
        let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
        (certified.report, Some(artifact))
    } else if certify {
        let certified = book.certify_due_date_aging_reconciliation(who, capability, &request)??;
        let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
        (certified.report, Some(artifact))
    } else {
        (
            book.read_scope(who, capability)??
                .reconcile_due_date_aging(&request)??,
            None,
        )
    };
    request.known_at = Some(report.known_at());
    let retained = artifact
        .as_ref()
        .map(|artifact| {
            notary::retain_report_artifact_for(
                book,
                files,
                args,
                artifact,
                capability,
                fa::ReportArtifactExpectation::DueDateAgingReconciliation(&request),
            )
        })
        .transpose()?;
    let digest = artifact.as_ref().map(|artifact| hex(artifact.digest()));
    out.known_at(report.known_at());
    out.effective(format!("as-of:{}", report.effective_through()));
    render_due_date_aging(out, book, capability, report.aging(), digest.as_deref())?;
    let item_count: u64 = report.rows().iter().map(|row| row.open_item_count).sum();
    out.event_with_certificate(
        "aging_reconciled",
        vec![
            ("basis", s("due-date")),
            ("account", s(&report.account().code)),
            ("account_vid", s(format!("{:032x}", report.account().vid.0))),
            ("name", s(&report.account().name)),
            ("known_at", Json::Int(i128::from(report.known_at().0))),
            ("effective_through", s(report.effective_through().render())),
            ("reconciled", Json::Bool(report.is_reconciled())),
            (
                "rows",
                Json::Arr(aging_comparison_rows(
                    report.rows(),
                    &units_at_known_at(book.book(), report.known_at()),
                )?),
            ),
            ("bands", Json::Arr(aging_bands_json(&report.aging().bands))),
            ("item_count", Json::Int(i128::from(item_count))),
        ],
        &format!(
            "due-date aging reconciliation for {} ({}) as of {}: reconciled={}; {} scheduled parts, {} unscheduled items",
            report.account().code,
            report.account().name,
            report.effective_through().render(),
            report.is_reconciled(),
            report.aging().items.len(),
            report.aging().unscheduled.len(),
        ),
        digest.as_deref(),
    );
    if let (Some(artifact), Some((bytes, retained))) = (artifact.as_ref(), retained) {
        notary::emit_report_artifact_for(
            out,
            args,
            artifact,
            "fa:due-date-aging-control-reconciliation:v1",
            &bytes,
            &retained,
            &notary::due_date_reconciliation_expectation_json(&request),
        );
    }
    Ok(())
}

/// `gl aging --reconcile` over every posting leaf or a selected list: one
/// chart, one whole-book aging fold and one control trial balance at a single
/// coordinate (plan §5.6–§5.7). Unselected leaves are listed as uncovered,
/// never printed as zero. This is an internal consistency report, not a close
/// permit or an external subledger attestation. With `saved`, the aging and
/// control sources are retained certificates reused byte-for-byte.
#[allow(clippy::too_many_arguments)]
fn gl_aging_portfolio(
    out: &Out,
    files: &Files,
    args: &Args,
    book: &mut BookRef<'_>,
    who: VId,
    capability: &Capability,
    certify: bool,
    request: AgingPortfolioRequest,
    saved: Option<&(fa::AgingCertificate, fa::ReportCertificate)>,
) -> Result<(), Fail> {
    let (portfolio, artifact) = if let Some((aging, control)) = saved {
        let certified =
            book.certify_aging_portfolio_from_sources(who, capability, aging, control, &request)??;
        let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
        (certified.report, Some(artifact))
    } else if certify {
        let certified = book.certify_aging_portfolio(who, capability, &request)??;
        let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
        (certified.report, Some(artifact))
    } else {
        (
            book.read_scope(who, capability)??
                .reconcile_aging_portfolio(&request)??,
            None,
        )
    };
    // The library resolves HEAD once and orders a selection before reading;
    // the replay expectation carries that normalized request.
    let request = portfolio.request().clone();
    let known_at = request.known_at.ok_or_else(|| {
        Fail::Internal("an aging portfolio was returned without its fixed recorded sequence".into())
    })?;
    out.known_at(known_at);
    let units = units_at_known_at(book.book(), known_at);
    let units = units.as_ref();
    let accounts = portfolio
        .accounts()
        .iter()
        .map(|rec| {
            Ok(obj(vec![
                ("account", s(&rec.account().code)),
                ("account_vid", s(format!("{:032x}", rec.account().vid.0))),
                ("name", s(&rec.account().name)),
                ("reconciled", Json::Bool(rec.is_reconciled())),
                ("rows", Json::Arr(aging_reconciliation_rows(rec, units)?)),
                ("item_count", Json::Int(rec.aging().items.len() as i128)),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let uncovered: Vec<Json> = portfolio
        .uncovered_accounts()
        .iter()
        .map(|row| {
            obj(vec![
                ("account", s(&row.code)),
                ("account_vid", s(format!("{:032x}", row.vid.0))),
                ("name", s(&row.name)),
            ])
        })
        .collect();
    let mut human = format!(
        "aging portfolio as of {} at sequence {}: {} accounts, reconciled={}, complete={}, pending_reservations={}",
        request.effective_through.render(),
        known_at.0,
        portfolio.accounts().len(),
        portfolio.is_reconciled(),
        portfolio.is_complete(),
        portfolio.has_pending_reservations(),
    );
    for rec in portfolio.accounts() {
        human.push_str(&format!(
            "\n  {} {}: reconciled={}",
            rec.account().code,
            rec.account().name,
            rec.is_reconciled()
        ));
    }
    for row in portfolio.uncovered_accounts() {
        human.push_str(&format!("\n  {} {}: not selected", row.code, row.name));
    }
    let scope = match &request.scope {
        AgingAccountScope::AllPosting => "all-posting",
        AgingAccountScope::Selected(_) => "selected",
    };
    let retained = artifact
        .as_ref()
        .map(|artifact| {
            notary::retain_report_artifact_for(
                book,
                files,
                args,
                artifact,
                capability,
                fa::ReportArtifactExpectation::AgingPortfolio(&request),
            )
        })
        .transpose()?;
    let digest = artifact.as_ref().map(|artifact| hex(artifact.digest()));
    out.event_with_certificate(
        "aging_portfolio_reconciled",
        vec![
            ("scope", s(scope)),
            ("known_at", Json::Int(i128::from(known_at.0))),
            ("effective_through", s(request.effective_through.render())),
            ("reconciled", Json::Bool(portfolio.is_reconciled())),
            ("complete", Json::Bool(portfolio.is_complete())),
            (
                "pending_reservations",
                Json::Bool(portfolio.has_pending_reservations()),
            ),
            ("accounts", Json::Arr(accounts)),
            ("uncovered", Json::Arr(uncovered)),
            (
                "bands",
                Json::Arr(aging_bands_json(&request.buckets.bands())),
            ),
        ],
        &human,
        digest.as_deref(),
    );
    if let (Some(artifact), Some((bytes, retained))) = (artifact.as_ref(), retained) {
        notary::emit_report_artifact_for(
            out,
            args,
            artifact,
            "fa:aging-portfolio:v1",
            &bytes,
            &retained,
            &notary::portfolio_expectation_json(&request),
        );
    }
    Ok(())
}

/// One `cash_flow_unit` row per native unit, shared by direct, policy and split cash flow.
fn cash_flow_units_json(
    cash_units: &[fa::CashFlowUnit],
    units: &fa_money::UnitRegistry,
) -> Result<Vec<Json>, Fail> {
    let section_json = |sec: CashFlowSection, unit_id: u32| -> Result<Json, Fail> {
        let fmt = |m: i128| render_amount(Amount::new(fa_money::UnitId(unit_id), m), units);
        Ok(obj(vec![
            ("inflows", s(fmt(sec.inflows)?)),
            ("outflows", s(fmt(sec.outflows)?)),
            ("net", s(fmt(sec.net)?)),
        ]))
    };
    cash_units
        .iter()
        .map(|u| {
            let unit_code = registered_unit_code(fa_money::UnitId(u.unit_id), units)?.to_string();
            let fmt = |m: i128| render_amount(Amount::new(fa_money::UnitId(u.unit_id), m), units);
            Ok(obj(vec![
                ("unit", s(&unit_code)),
                ("opening", s(fmt(u.opening)?)),
                ("operating", section_json(u.operating, u.unit_id)?),
                ("investing", section_json(u.investing, u.unit_id)?),
                ("financing", section_json(u.financing, u.unit_id)?),
                (
                    "exchange_effects",
                    section_json(u.exchange_effects, u.unit_id)?,
                ),
                ("net_change", s(fmt(u.net_change)?)),
                ("closing", s(fmt(u.closing)?)),
            ]))
        })
        .collect()
}

/// `gl cash-flow` with a rule policy (fa-i9yn): each selected cash leg's
/// activity derives from its non-cash counterparts' account rules, or from an
/// explicit whole-leg override, and the original cash engine then classifies
/// it. No amount is split, netted or inferred; `decisions` records the basis
/// of every leg. A supplied activation cites the separately verified native
/// authorization history; the report certificate proves its exact inputs and math.
#[allow(clippy::too_many_arguments)]
fn gl_policy_cash_flow(
    out: &Out,
    files: &Files,
    args: &Args,
    book: &mut BookRef<'_>,
    who: VId,
    capability: &Capability,
    certify: bool,
    mut request: RollForwardRequest,
    policy: fa::cash_flow_policy::CashFlowPolicy,
    activation: Option<&fa::cash_flow_policy_activation::ActivatedCashFlowPolicy>,
) -> Result<(), Fail> {
    let (report, artifact) = if certify {
        let certified =
            book.certify_cash_flow_with_policy(who, capability, &request, &policy)??;
        request.known_at = Some(certified.certificate().known_at());
        let artifact = fa::ReportArtifact::try_from(certified.certificate())?;
        (certified.report().clone(), Some(artifact))
    } else {
        let scope = book.read_scope(who, capability)??;
        (scope.cash_flow_with_policy(&request, &policy)??, None)
    };
    // The certificate binds the policy the report carries.
    let policy = report.policy().clone();
    let cf = report.report();
    let source = cf.source();
    out.known_at(source.known_at());
    let retained = artifact
        .as_ref()
        .map(|artifact| {
            notary::retain_report_artifact_for(
                book,
                files,
                args,
                artifact,
                capability,
                fa::ReportArtifactExpectation::PolicyCashFlow {
                    request: &request,
                    policy: &policy,
                },
            )
        })
        .transpose()?;
    let digest = artifact.as_ref().map(|artifact| hex(artifact.digest()));
    if let Some(activation) = activation {
        crate::cash_policy::emit_selected(
            out,
            activation,
            source.effective_from(),
            source.effective_through(),
            source.known_at(),
        );
    }
    render_policy_cash_flow(out, book, &report, digest.as_deref())?;
    if let (Some(artifact), Some((bytes, retained))) = (artifact.as_ref(), retained) {
        notary::emit_report_artifact_for(
            out,
            args,
            artifact,
            "fa:policy-cash-flow:v1",
            &bytes,
            &retained,
            &notary::policy_cash_flow_expectation_json(&request, &policy),
        );
    }
    Ok(())
}

pub(crate) fn render_policy_cash_flow(
    out: &Out,
    book: &BookRef<'_>,
    report: &fa::cash_flow_policy::PolicyCashFlow,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let policy = report.policy();
    let cf = report.report();
    let source = cf.source();
    out.known_at(source.known_at());
    let units = units_at_known_at(book.book(), source.known_at());
    let units = units.as_ref();
    let cash_accounts: Vec<Json> = source.accounts().iter().map(|a| s(&a.code)).collect();
    let unit_rows = cash_flow_units_json(cf.units(), units)?;
    let decisions: Vec<Json> = report
        .decisions()
        .iter()
        .map(|decision| {
            obj(vec![
                ("entry_digest", s(hex(&decision.entry_digest))),
                ("leg_index", Json::Int(i128::from(decision.leg_index))),
                ("activity", s(cash_flow_activity_name(decision.activity))),
                (
                    "basis",
                    s(match decision.basis {
                        fa::cash_flow_policy::CashFlowDecisionBasis::AccountRules => {
                            "account_rules"
                        }
                        fa::cash_flow_policy::CashFlowDecisionBasis::ExplicitOverride => "override",
                        fa::cash_flow_policy::CashFlowDecisionBasis::InternalTransfer => {
                            "internal_transfer"
                        }
                    }),
                ),
            ])
        })
        .collect();
    let human = format!(
        "policy cash flow `{}` ({}..={}): {} unit(s), {} cash leg decision(s)",
        policy.name,
        source.effective_from().render(),
        source.effective_through().render(),
        cf.units().len(),
        report.decisions().len()
    );
    out.event_with_certificate(
        "policy_cash_flow",
        vec![
            ("policy", s(&policy.name)),
            ("label", s(source.label())),
            ("known_at", Json::Int(i128::from(source.known_at().0))),
            ("effective_from", s(source.effective_from().render())),
            ("effective_through", s(source.effective_through().render())),
            ("cash_accounts", Json::Arr(cash_accounts)),
            ("units", Json::Arr(unit_rows)),
            ("decisions", Json::Arr(decisions)),
        ],
        &human,
        certificate,
    );
    Ok(())
}

pub(crate) fn render_split_cash_flow(
    out: &Out,
    book: &BookRef<'_>,
    report: &fa::cash_flow_split::SplitCashFlow,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let source = report.source();
    out.known_at(source.known_at());
    let units = units_at_known_at(book.book(), source.known_at());
    let units = units.as_ref();
    let unit_rows = cash_flow_units_json(report.units(), units)?;
    let split_rows = cash_flow_split_rows_json(report, units)?;
    let cash_accounts = source
        .accounts()
        .iter()
        .map(|account| s(&account.code))
        .collect();
    let human = format!(
        "split cash flow `{}` ({}..={}): {} unit(s), {} original cash leg split(s)",
        report.definition().name,
        source.effective_from().render(),
        source.effective_through().render(),
        report.units().len(),
        report.definition().splits.len(),
    );
    out.event_with_certificate(
        "split_cash_flow",
        vec![
            ("policy", s(&report.definition().name)),
            ("label", s(source.label())),
            ("known_at", Json::Int(i128::from(source.known_at().0))),
            ("effective_from", s(source.effective_from().render())),
            ("effective_through", s(source.effective_through().render())),
            ("cash_accounts", Json::Arr(cash_accounts)),
            ("units", Json::Arr(unit_rows)),
            ("splits", Json::Arr(split_rows)),
        ],
        &human,
        certificate,
    );
    Ok(())
}

pub(crate) fn render_cash_flow(
    out: &Out,
    book: &BookRef<'_>,
    cf: &fa::CashFlow,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let source = cf.source();
    out.known_at(source.known_at());
    let units = units_at_known_at(book.book(), source.known_at());
    let units = units.as_ref();
    let cash_accounts: Vec<Json> = source.accounts().iter().map(|a| s(&a.code)).collect();
    let unit_rows = cash_flow_units_json(cf.units(), units)?;
    let human = format!(
        "cash flow `{}` ({}..={}): {} unit(s)",
        cf.definition().name,
        source.effective_from().render(),
        source.effective_through().render(),
        cf.units().len()
    );
    out.event_with_certificate(
        "cash_flow",
        vec![
            ("policy", s(&cf.definition().name)),
            ("label", s(source.label())),
            ("known_at", Json::Int(i128::from(source.known_at().0))),
            ("effective_from", s(source.effective_from().render())),
            ("effective_through", s(source.effective_through().render())),
            ("cash_accounts", Json::Arr(cash_accounts)),
            ("units", Json::Arr(unit_rows)),
        ],
        &human,
        certificate,
    );
    Ok(())
}

pub(crate) fn render_indirect_cash_flow(
    out: &Out,
    book: &BookRef<'_>,
    report: &fa::IndirectCashFlow,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let source = report.cash().source();
    out.known_at(source.known_at());
    let units = units_at_known_at(book.book(), source.known_at());
    let units = units.as_ref();
    let income_periods: Vec<String> = report
        .income()
        .columns
        .first()
        .map(|column| column.periods.clone())
        .unwrap_or_default();
    let cash_accounts: Vec<Json> = source.accounts().iter().map(|a| s(&a.code)).collect();
    let mut accounts_by_id: std::collections::BTreeMap<u128, String> = source
        .accounts()
        .iter()
        .map(|a| (a.id, a.code.clone()))
        .collect();
    if let Some(nc) = report.non_cash_source() {
        for a in nc.accounts() {
            accounts_by_id.entry(a.id).or_insert_with(|| a.code.clone());
        }
    }
    let unit_rows: Vec<Json> = report
        .units()
        .iter()
        .map(|u| {
            let unit_code = registered_unit_code(fa_money::UnitId(u.unit_id), units)?.to_string();
            let fmt = |m: i128| render_amount(Amount::new(fa_money::UnitId(u.unit_id), m), units);
            Ok(obj(vec![
                ("unit", s(&unit_code)),
                ("net_income", s(fmt(u.net_income)?)),
                ("non_cash", s(fmt(u.non_cash)?)),
                ("working_capital", s(fmt(u.working_capital)?)),
                ("non_operating", s(fmt(u.non_operating)?)),
                ("operating", s(fmt(u.operating)?)),
                ("direct_operating", s(fmt(u.direct_operating)?)),
                ("operating_residual", s(fmt(u.operating_residual)?)),
                ("opening", s(fmt(u.opening)?)),
                ("investing", s(fmt(u.investing)?)),
                ("financing", s(fmt(u.financing)?)),
                ("exchange_effects", s(fmt(u.exchange_effects)?)),
                ("net_change", s(fmt(u.net_change)?)),
                ("closing", s(fmt(u.closing)?)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    let contributions: Vec<Json> = report
        .contributions()
        .iter()
        .map(|c| {
            let unit_code = registered_unit_code(fa_money::UnitId(c.unit_id), units)?.to_string();
            let fmt = |m: i128| render_amount(Amount::new(fa_money::UnitId(c.unit_id), m), units);
            let acc_code = accounts_by_id
                .get(&c.account_id)
                .cloned()
                .unwrap_or_else(|| format!("{:032x}", c.account_id));
            Ok(obj(vec![
                ("entry_digest", s(hex(&c.entry_digest))),
                ("leg_index", Json::Int(i128::from(c.leg_index))),
                ("account", s(&acc_code)),
                ("account_vid", s(format!("{:032x}", c.account_id))),
                ("unit", s(&unit_code)),
                ("amount", s(fmt(c.amount)?)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    let human = format!(
        "indirect cash flow `{}` ({}..={}): {} unit(s), {} adjustment contribution(s)",
        report.definition().name,
        source.effective_from().render(),
        source.effective_through().render(),
        report.units().len(),
        report.contributions().len()
    );
    out.event_with_certificate(
        "indirect_cash_flow",
        vec![
            ("policy", s(&report.definition().name)),
            ("cash_policy", s(report.cash().definition_name())),
            ("label", s(source.label())),
            ("known_at", Json::Int(i128::from(source.known_at().0))),
            ("effective_from", s(source.effective_from().render())),
            ("effective_through", s(source.effective_through().render())),
            (
                "income_periods",
                Json::Arr(income_periods.iter().map(s).collect()),
            ),
            ("cash_accounts", Json::Arr(cash_accounts)),
            ("units", Json::Arr(unit_rows)),
            ("contributions", Json::Arr(contributions)),
        ],
        &human,
        certificate,
    );
    Ok(())
}

/// An explicit split policy classifies portions of original cash legs. Resolve
/// HEAD once, validate every supplied currency against that admitted native
/// source, then use the same fixed prefix for computation and certification.
#[allow(clippy::too_many_arguments)]
fn gl_split_cash_flow(
    out: &Out,
    files: &Files,
    args: &Args,
    book: &mut BookRef<'_>,
    who: VId,
    capability: &Capability,
    certify: bool,
    mut request: RollForwardRequest,
    parsed: ParsedCashFlowSplits,
) -> Result<(), Fail> {
    let scope = book.read_scope(who, capability)??;
    let source = scope.general_ledger(&request)??;
    request.known_at = Some(source.known_at());
    let definition = parsed.bind_to_source(&source)?;
    drop(source);
    let (report, artifact) = if certify {
        let certified = book.certify_cash_flow_split(who, capability, &request, &definition)??;
        let artifact = fa::ReportArtifact::try_from(certified.certificate())?;
        (certified.report().clone(), Some(artifact))
    } else {
        (scope.split_cash_flow(&request, &definition)??, None)
    };
    let source = report.source();
    out.known_at(source.known_at());
    let units = units_at_known_at(book.book(), source.known_at());
    let units = units.as_ref();
    let unit_rows = cash_flow_units_json(report.units(), units)?;
    let split_rows = cash_flow_split_rows_json(&report, units)?;
    let cash_accounts = source
        .accounts()
        .iter()
        .map(|account| s(&account.code))
        .collect();
    // Formatting a replay expectation also checks its 1 MiB transport bound.
    // This must happen before retention or creation of a certificate file.
    let expected = artifact
        .as_ref()
        .map(|_| notary::split_cash_flow_expectation_json(&request, &report, units))
        .transpose()?;
    let human = format!(
        "split cash flow `{}` ({}..={}): {} unit(s), {} original cash leg split(s)",
        report.definition().name,
        source.effective_from().render(),
        source.effective_through().render(),
        report.units().len(),
        report.definition().splits.len(),
    );
    let retained = artifact
        .as_ref()
        .map(|artifact| {
            notary::retain_report_artifact_for(
                book,
                files,
                args,
                artifact,
                capability,
                fa::ReportArtifactExpectation::SplitCashFlow {
                    request: &request,
                    definition: report.definition(),
                },
            )
        })
        .transpose()?;
    let digest = artifact.as_ref().map(|artifact| hex(artifact.digest()));
    out.event_with_certificate(
        "split_cash_flow",
        vec![
            ("policy", s(&report.definition().name)),
            ("label", s(source.label())),
            ("known_at", Json::Int(i128::from(source.known_at().0))),
            ("effective_from", s(source.effective_from().render())),
            ("effective_through", s(source.effective_through().render())),
            ("cash_accounts", Json::Arr(cash_accounts)),
            ("units", Json::Arr(unit_rows)),
            ("splits", Json::Arr(split_rows)),
        ],
        &human,
        digest.as_deref(),
    );
    if let (Some(artifact), Some((bytes, retained)), Some(expected)) =
        (artifact.as_ref(), retained, expected.as_ref())
    {
        notary::emit_report_artifact_for(
            out,
            args,
            artifact,
            fa::cash_flow_split::CASH_FLOW_SPLIT_FORMAT,
            &bytes,
            &retained,
            expected,
        );
    }
    Ok(())
}

/// These plain reports fold a complete prefix before projecting accounts or
/// dates. Keep dispatch's pre-input scope check and the handler in agreement.
pub(super) fn plain_gl_prefix_read(args: &Args) -> bool {
    let sub = args.positional.get(1).map(String::as_str);
    !args.switch("--certify")
        && args.flag("--certificate-out").is_none()
        && (matches!(sub, Some("detail" | "roll-forward" | "cash-flow"))
            || sub == Some("aging") && !args.switch("--reconcile"))
}

#[allow(clippy::too_many_arguments)]
fn open_gl_book<'a>(
    books: &'a mut BookSource<'_>,
    args: &Args,
    files: &Files,
    out: &Out,
    who: VId,
    capability: &Capability,
    certify: bool,
    prefix_read: bool,
) -> Result<BookRef<'a>, Fail> {
    let is_scenario_branch = args
        .flag("--branch")
        .is_some_and(|branch| branch != "trunk");
    let sub = args.positional.get(1).map(String::as_str);
    let mut admitted_prefix = None;
    let admit_report = |book: &mut Book| -> Result<(), Fail> {
        if certify {
            gl_certificate_preflight(book, files, args, capability)?;
        } else if prefix_read {
            // These plain reports read one complete recorded prefix before
            // projecting their account/date selection. Admit that prefix,
            // never the selected output rows, and keep all non-temporal
            // scopes fail-closed. Instant resolution still needs head access.
            let scope = book.read_scope(who, capability)??;
            let (known_at, _) = known_at_read_flag(args, book, out, capability)?;
            let at = scope.admit_whole_book(known_at)??;
            book.prepare_report_history(who, capability, known_at)??;
            admitted_prefix = Some(at);
            return Ok(());
        } else {
            book.read_scope(who, capability)??;
            fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        let known_at = if !is_scenario_branch {
            if certify && sub != Some("lots") {
                gl_known_at(args, book, out, capability)?
            } else {
                known_at_flag(args, book, out, capability)?.0
            }
        } else {
            None
        };
        book.prepare_report_history(who, capability, known_at)??;
        Ok(())
    };
    if prefix_read {
        let book = books.open_admitted_unstamped(args, admit_report)?;
        if let Some(at) = admitted_prefix {
            out.at_prefix(&book, at);
        } else {
            out.at_book(&book)?;
        }
        Ok(book)
    } else {
        books.open_admitted(args, admit_report)
    }
}

pub(super) fn gl_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.flag_all("--certificate-out").len() > 1 {
        return Err(usage(
            "--certificate-out may be supplied only once",
            "use --certify or --certificate-out <new-file>",
        ));
    }
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let sub = args.positional.get(1).map(String::as_str);
    if args.flag("--policy-name").is_some() && sub != Some("cash-flow") {
        return Err(usage(
            "--policy-name selects an approved cash-flow classification policy",
            "fa gl cash-flow --policy-name <name> --account <code> --from YYYY-MM-DD --to YYYY-MM-DD",
        ));
    }
    // The saved-source flags are gl aging's; any other subcommand would fold
    // afresh and silently ignore the source, so they are refused there.
    if sub != Some("aging")
        && let Some(flag) = [
            "--from-source",
            "--aging-certificate",
            "--control-certificate",
        ]
        .into_iter()
        .find(|flag| args.flag(flag).is_some())
    {
        return Err(usage(
            format!("{flag} is a saved source of gl aging, not of this subcommand"),
            AGING_SOURCES_EXAMPLE,
        ));
    }
    if certify
        && !matches!(
            sub,
            Some("detail" | "roll-forward" | "aging" | "cash-flow" | "lots")
        )
    {
        return Err(usage(
            "certification is available for gl detail, roll-forward, aging, cash-flow, and lots",
            "use gl detail|roll-forward|aging|cash-flow|lots --certify",
        ));
    }
    if sub != Some("aging") && args.flag("--basis").is_some() {
        return Err(usage(
            "--basis selects gl aging's age measure, not this subcommand's",
            "fa gl aging --basis due-date --as-of YYYY-MM-DD --book <dir>",
        ));
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(
        args,
        if certify {
            &["read", "produce"]
        } else {
            &["read"]
        },
    )?;
    let out = &ctx.out;
    let files = &ctx.files;
    let prefix_read = plain_gl_prefix_read(args);
    match sub {
        Some("detail") => {
            if args.positional.len() != 2 {
                return Err(usage(
                    "unexpected gl detail argument",
                    "fa gl detail --account <code> --from YYYY-MM-DD --to YYYY-MM-DD --book <dir>",
                ));
            }
            let mut book = open_gl_book(
                &mut ctx.books,
                args,
                files,
                out,
                who,
                &capability,
                certify,
                prefix_read,
            )?;
            let req = parse_gl_scope(
                args,
                &book,
                &capability,
                out,
                "gl-detail",
                "fa gl detail --account 1000 --from 2026-03-01 --to 2026-03-31 --book <dir>",
            )?;
            book.prepare_report_history(who, &capability, req.known_at)??;
            let (gl, artifact) = if certify {
                let certified = book.certify_general_ledger(who, &capability, &req)??;
                let artifact = fa::ReportArtifact::try_from(certified.source_certificate())?;
                (certified.report().clone(), Some(artifact))
            } else {
                (book.general_ledger(who, &capability, &req)??, None)
            };
            let presentation = general_ledger_presentation(&book, &gl)?;
            let replay_options = artifact
                .as_ref()
                .map(|_| notary::general_ledger_replay_options(&book, &gl))
                .transpose()?;
            let retained = artifact
                .as_ref()
                .map(|artifact| {
                    notary::retain_report_artifact(
                        &mut book,
                        &ctx.files,
                        args,
                        artifact,
                        &capability,
                    )
                })
                .transpose()?;
            let digest = artifact.as_ref().map(|artifact| hex(artifact.digest()));
            render_general_ledger(out, &gl, presentation, digest.as_deref());
            if let (Some(artifact), Some((bytes, retained)), Some(options)) =
                (artifact.as_ref(), retained, replay_options.as_deref())
            {
                // Detail is the deterministic view of this complete source,
                // not a newly invented general-ledger certificate format.
                notary::emit_general_ledger_certificate(
                    out, args, artifact, &bytes, &retained, options,
                );
            }
            Ok(())
        }
        Some("roll-forward") => {
            if args.positional.len() != 2 {
                return Err(usage(
                    "unexpected gl roll-forward argument",
                    "fa gl roll-forward --account <code> --from YYYY-MM-DD --to YYYY-MM-DD --book <dir>",
                ));
            }
            let mut book = open_gl_book(
                &mut ctx.books,
                args,
                files,
                out,
                who,
                &capability,
                certify,
                prefix_read,
            )?;
            let req = parse_gl_scope(
                args,
                &book,
                &capability,
                out,
                "roll-forward",
                "fa gl roll-forward --account 1000 --from 2026-03-01 --to 2026-03-31 --book <dir>",
            )?;
            book.prepare_report_history(who, &capability, req.known_at)??;
            let (rf, artifact, replay_options) = if certify {
                let certified = book.certify_roll_forward(who, &capability, &req)??;
                let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
                let options = notary::roll_forward_replay_options(
                    &book,
                    &certified.certificate,
                    &certified.report,
                )?;
                (certified.report, Some(artifact), Some(options))
            } else {
                (book.roll_forward(who, &capability, &req)??, None, None)
            };
            out.known_at(CommitSeq(rf.known_at));
            let units = units_at_known_at(&book, CommitSeq(rf.known_at));
            let units = units.as_ref();
            let accounts_by_id: std::collections::BTreeMap<u128, _> =
                rf.accounts.iter().map(|a| (a.id, a)).collect();
            let buckets: Vec<Json> = rf
                .buckets
                .iter()
                .map(|b| {
                    obj(vec![
                        ("class", s(b.class.name().unwrap_or("unknown"))),
                        ("reason_code", s(&b.reason_code)),
                        (
                            "rule_digest",
                            b.rule_digest.as_ref().map_or(Json::Null, |d| s(hex(d))),
                        ),
                    ])
                })
                .collect();
            let rows: Vec<Json> = rf
                .rows
                .iter()
                .map(|row| {
                    let acc = accounts_by_id
                        .get(&row.account_id)
                        .ok_or_else(|| Fail::Internal("roll-forward row account missing".into()))?;
                    let unit_code =
                        registered_unit_code(fa_money::UnitId(row.unit_id), units)?.to_string();
                    let fmt = |m: i128| {
                        render_amount(Amount::new(fa_money::UnitId(row.unit_id), m), units)
                    };
                    let activity: Vec<Json> = row
                        .activity
                        .iter()
                        .map(|m| Ok(s(fmt(*m)?)))
                        .collect::<Result<_, Fail>>()?;
                    Ok(obj(vec![
                        ("account", s(&acc.code)),
                        ("account_vid", s(format!("{:032x}", row.account_id))),
                        ("name", s(&acc.name)),
                        (
                            "type",
                            s(AccountType(acc.account_type).name().unwrap_or("unknown")),
                        ),
                        ("unit", s(&unit_code)),
                        ("opening", s(fmt(row.opening)?)),
                        ("activity", Json::Arr(activity)),
                        ("net_change", s(fmt(row.net_change)?)),
                        ("closing", s(fmt(row.closing)?)),
                    ]))
                })
                .collect::<Result<_, Fail>>()?;
            let human = format!(
                "roll-forward `{}` ({}..={}): {} row(s), {} movement(s)",
                rf.label,
                rf.effective_from.render(),
                rf.effective_through.render(),
                rf.rows.len(),
                rf.movements.len()
            );
            let retained = artifact
                .as_ref()
                .map(|artifact| {
                    notary::retain_report_artifact(
                        &mut book,
                        &ctx.files,
                        args,
                        artifact,
                        &capability,
                    )
                })
                .transpose()?;
            let digest = artifact.as_ref().map(|artifact| hex(artifact.digest()));
            out.event_with_certificate(
                "roll_forward",
                vec![
                    ("label", s(&rf.label)),
                    ("known_at", Json::Int(i128::from(rf.known_at))),
                    ("effective_from", s(rf.effective_from.render())),
                    ("effective_through", s(rf.effective_through.render())),
                    ("buckets", Json::Arr(buckets)),
                    ("rows", Json::Arr(rows)),
                    ("movement_count", Json::Int(rf.movements.len() as i128)),
                ],
                &human,
                digest.as_deref(),
            );
            if let (Some(artifact), Some((bytes, retained)), Some(options)) =
                (artifact.as_ref(), retained, replay_options.as_deref())
            {
                notary::emit_general_ledger_certificate(
                    out, args, artifact, &bytes, &retained, options,
                );
            }
            Ok(())
        }
        Some("aging") => {
            // `fa aging ar|ap` (plan §15.3; fa-kxc4 roles): the one account
            // holding the receivable or payable role.
            let role = match args.positional.get(2).map(String::as_str) {
                Some("ar") => Some("receivable"),
                Some("ap") => Some("payable"),
                _ => None,
            };
            if args.positional.len() != 2 + usize::from(role.is_some()) {
                return Err(usage(
                    "unexpected gl aging argument",
                    "fa gl aging [ar | ap | --account <code[,code...]> | --all-posting] --as-of YYYY-MM-DD [--bucket <days>]... [--reconcile] --book <dir>",
                ));
            }
            if role.is_some()
                && (args.flag("--account").is_some()
                    || args.switch("--all-posting")
                    || args.switch("--reconcile")
                    || args.flag("--from-source").is_some())
            {
                return Err(usage(
                    "gl aging ar|ap names its account by role; it takes no --account, --all-posting, --reconcile or --from-source",
                    "fa aging ar --as-of YYYY-MM-DD, or fa gl aging --account <code> --as-of YYYY-MM-DD",
                ));
            }
            let mut book = open_gl_book(
                &mut ctx.books,
                args,
                files,
                out,
                who,
                &capability,
                certify,
                prefix_read,
            )?;
            let as_of = args.require("--as-of", "YYYY-MM-DD")?;
            let day = DateDay::parse(as_of).map_err(|e| {
                usage(
                    format!("{e}; --as-of requires a civil date"),
                    "--as-of YYYY-MM-DD",
                )
            })?;
            let raw_buckets: Vec<&str> = args
                .flag_all("--bucket")
                .into_iter()
                .flat_map(|s| s.split(','))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            let buckets = if raw_buckets.is_empty() {
                AgingBuckets::thirty_day()
            } else {
                let bounds: Vec<u32> = raw_buckets
                    .into_iter()
                    .map(|b| {
                        b.parse::<u32>().map_err(|_| {
                            usage(
                                format!(
                                    "invalid aging bucket `{b}`: expected nonnegative integer days"
                                ),
                                "--bucket 0 --bucket 30 --bucket 60 --bucket 90",
                            )
                        })
                    })
                    .collect::<Result<_, Fail>>()?;
                AgingBuckets::new(bounds)
                    .map_err(|e| usage(e.to_string(), "--bucket 0 --bucket 30 --bucket 60"))?
            };
            // Every --account occurrence counts, as in the other gl subcommands:
            // repeated flags and comma lists both name several leaves.
            let account_codes: Vec<&str> = args
                .flag_all("--account")
                .into_iter()
                .flat_map(|codes| codes.split(','))
                .map(str::trim)
                .collect();
            let reconcile = args.switch("--reconcile");
            let (from_source, saved_pair) = aging_source_flags(args, certify, reconcile)?;
            let due_date = match args.flag("--basis") {
                None | Some("effective-date") => false,
                Some("due-date") => true,
                Some(other) => {
                    return Err(usage(
                        format!("unknown aging basis `{other}`"),
                        "--basis effective-date (the default) or --basis due-date",
                    ));
                }
            };
            if due_date
                && reconcile
                && (account_codes.len() != 1
                    || account_codes[0].is_empty()
                    || args.switch("--all-posting"))
            {
                return Err(usage(
                    "due-date aging reconciliation requires one explicit posting account",
                    "fa gl aging --basis due-date --reconcile --account <code> --as-of YYYY-MM-DD [--certify]",
                ));
            }
            if !reconcile && account_codes.len() > 1 {
                return Err(usage(
                    "gl aging ages one --account, or every account when --account is omitted",
                    "fa gl aging --account 1200 --as-of YYYY-MM-DD --book <dir>; to tie several leaves to their control balances add --reconcile",
                ));
            }
            let account = account_codes
                .first()
                .map(|code| account_vid(book.context().book_id, code));
            let known_at = gl_known_at(args, &book, out, &capability)?;
            let account = match role {
                None => account,
                Some(role) => {
                    let scope = book.read_scope(who, &capability)??;
                    let (at, roles) = scope.account_roles(known_at)??;
                    let holders: Vec<fgdb_types::VId> =
                        roles.accounts_with(role).into_iter().collect();
                    match holders.as_slice() {
                        [only] => Some(*only),
                        [] => {
                            return Err(usage(
                                format!("no account holds the {role} role at sequence {}", at.0),
                                format!(
                                    "fa chart role <account> {role} assigns it (fa chart roles lists the roles), or age an account with --account <code>"
                                ),
                            ));
                        }
                        many => {
                            let mut codes: Vec<String> = scope
                                .accounts_at(at)??
                                .into_iter()
                                .filter(|a| many.contains(&a.vid))
                                .map(|a| a.code)
                                .collect();
                            codes.sort();
                            return Err(usage(
                                format!(
                                    "{} accounts hold the {role} role ({})",
                                    codes.len(),
                                    codes.join(", ")
                                ),
                                format!(
                                    "age one with fa gl aging --account <code>, or tie them all with fa gl aging --account {} --reconcile",
                                    codes.join(",")
                                ),
                            ));
                        }
                    }
                }
            };
            book.prepare_report_history(who, &capability, known_at)??;
            if due_date && reconcile {
                let request = AgingReconciliationRequest {
                    account: account.ok_or_else(|| {
                        usage(
                            "due-date reconciliation requires --account",
                            "--account <code>",
                        )
                    })?,
                    effective_through: day,
                    known_at,
                    buckets,
                };
                return gl_due_date_aging_reconciliation(
                    out,
                    &ctx.files,
                    args,
                    &mut book,
                    who,
                    &capability,
                    certify,
                    request,
                    saved_pair,
                );
            }
            // Saved certificates are read after admission, and their own
            // prefix is prepared before the library replays them.
            let saved = match saved_pair {
                Some((aging_value, control_value)) => {
                    let aging = notary::certificate_input(
                        &book,
                        &ctx.files,
                        "--aging-certificate",
                        aging_value,
                        who,
                        &capability,
                        fa::AgingCertificate::decode,
                    )?;
                    let control = notary::certificate_input(
                        &book,
                        &ctx.files,
                        "--control-certificate",
                        control_value,
                        who,
                        &capability,
                        fa::ReportCertificate::decode,
                    )?;
                    let prefix = aging.source().known_at.min(control.known_at);
                    book.prepare_report_history(who, &capability, Some(prefix))??;
                    Some((aging, control))
                }
                None => None,
            };
            let source = match from_source {
                Some(value) => {
                    let source = notary::certificate_input(
                        &book,
                        &ctx.files,
                        "--from-source",
                        value,
                        who,
                        &capability,
                        fa::ReportCertificate::decode,
                    )?;
                    // The saved open-items selection is the account; a stated
                    // --account is the recipient's question, never a re-selection.
                    if let (Some(stated), fa::ReportSelection::OpenItems { account: saved }) =
                        (account, &source.selection)
                        && *saved != Some(stated)
                    {
                        return Err(fa_journal::Refusal::new(
                            fa::certificate::code::CERTIFICATE_INVALID,
                            exit::VERIFICATION,
                            "the saved open-items certificate selects a different account than --account",
                            "plan §13.6 (a retained source answers only the question it was certified for)",
                            "pass the open-items certificate of the account you mean, or omit --account to accept its selection",
                        )
                        .into());
                    }
                    book.prepare_report_history(who, &capability, Some(source.known_at))??;
                    Some(source)
                }
                None => None,
            };
            out.effective(format!("as-of:{day}"));
            let all_posting = args.switch("--all-posting");
            if all_posting && !reconcile {
                return Err(usage(
                    "--all-posting selects the accounts of an aging reconciliation",
                    "fa gl aging --all-posting --as-of YYYY-MM-DD --reconcile --book <dir>",
                ));
            }
            if due_date {
                let certified = if let Some(source) = &source {
                    Some(book.certify_due_date_aging_from_source(
                        who,
                        &capability,
                        source,
                        day,
                        &buckets,
                    )??)
                } else if certify {
                    Some(book.certify_due_date_aging(
                        who,
                        &capability,
                        &fa::AgingRequest {
                            account,
                            effective_through: day,
                            known_at,
                            buckets: buckets.clone(),
                        },
                    )??)
                } else {
                    None
                };
                if let Some(certified) = certified {
                    let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
                    let request = certified.certificate.request()?;
                    let (bytes, retained) = notary::retain_report_artifact(
                        &mut book,
                        &ctx.files,
                        args,
                        &artifact,
                        &capability,
                    )?;
                    let digest = hex(artifact.digest());
                    render_due_date_aging(
                        out,
                        &book,
                        &capability,
                        &certified.report,
                        Some(&digest),
                    )?;
                    notary::emit_report_artifact_for(
                        out,
                        args,
                        &artifact,
                        "fa:due-date-aging:v1",
                        &bytes,
                        &retained,
                        &notary::due_date_aging_expectation_json(&request),
                    );
                    return Ok(());
                }
                let report =
                    book.due_date_aging(&capability, account, day, known_at, &buckets)??;
                return render_due_date_aging(out, &book, &capability, &report, None);
            }
            if reconcile {
                // One code keeps the single-leaf report. Several codes, or the
                // explicit --all-posting, reconcile several leaves at one
                // coordinate. A missing selection is never read as the whole book.
                let acc_vid = match (account_codes.as_slice(), all_posting) {
                    ([code], false) => account_vid(book.context().book_id, code),
                    ([], false) => {
                        return Err(usage(
                            "--reconcile requires --account <code[,code...]> or --all-posting",
                            "fa gl aging --account 1200 --as-of YYYY-MM-DD --reconcile --book <dir> (one leaf); --account 1200,2100 or --all-posting reconciles several leaves at one coordinate",
                        ));
                    }
                    ([_, ..], true) => {
                        return Err(usage(
                            "--all-posting and --account are separate account selections",
                            "pass either --account <code[,code...]> or --all-posting",
                        ));
                    }
                    (codes, _) => {
                        let scope = if codes.is_empty() {
                            AgingAccountScope::AllPosting
                        } else {
                            if codes.iter().any(|code| code.is_empty()) {
                                return Err(usage(
                                    "--account lists posting account codes separated by commas",
                                    "fa gl aging --account 1200,2100 --as-of YYYY-MM-DD --reconcile --book <dir>",
                                ));
                            }
                            AgingAccountScope::Selected(
                                codes
                                    .iter()
                                    .map(|code| account_vid(book.context().book_id, code))
                                    .collect(),
                            )
                        };
                        let request = AgingPortfolioRequest {
                            scope,
                            effective_through: day,
                            known_at,
                            buckets,
                        };
                        return gl_aging_portfolio(
                            out,
                            &ctx.files,
                            args,
                            &mut book,
                            who,
                            &capability,
                            certify,
                            request,
                            saved.as_ref(),
                        );
                    }
                };
                let mut request = AgingReconciliationRequest {
                    account: acc_vid,
                    effective_through: day,
                    known_at,
                    buckets,
                };
                let (rec, artifact) = if let Some((aging, control)) = &saved {
                    let certified = book
                        .certify_effective_date_aging_reconciliation_from_sources(
                            who,
                            &capability,
                            aging,
                            control,
                            &request,
                        )??;
                    let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
                    (certified.report, Some(artifact))
                } else if certify {
                    let certified = book.certify_effective_date_aging_reconciliation(
                        who,
                        &capability,
                        &request,
                    )??;
                    request.known_at = Some(certified.report.known_at());
                    let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
                    (certified.report, Some(artifact))
                } else {
                    (
                        book.read_scope(who, &capability)??
                            .reconcile_effective_date_aging(&request)??,
                        None,
                    )
                };
                out.known_at(rec.known_at());
                let units = units_at_known_at(&book, rec.known_at());
                let units = units.as_ref();
                let bands = aging_bands_json(&rec.aging().bands);
                let rows = aging_reconciliation_rows(&rec, units)?;
                let human = format!(
                    "aging reconciliation for {} ({}) as of {}: reconciled={}",
                    rec.account().code,
                    rec.account().name,
                    rec.effective_through().render(),
                    rec.is_reconciled()
                );
                let retained = artifact
                    .as_ref()
                    .map(|artifact| {
                        notary::retain_report_artifact_for(
                            &mut book,
                            &ctx.files,
                            args,
                            artifact,
                            &capability,
                            fa::ReportArtifactExpectation::AgingReconciliation(&request),
                        )
                    })
                    .transpose()?;
                let digest = artifact.as_ref().map(|artifact| hex(artifact.digest()));
                out.event_with_certificate(
                    "aging_reconciled",
                    vec![
                        // The effective-date contract: no due-date basis.
                        ("basis", Json::Null),
                        ("account", s(&rec.account().code)),
                        ("account_vid", s(format!("{:032x}", rec.account().vid.0))),
                        ("name", s(&rec.account().name)),
                        ("known_at", Json::Int(i128::from(rec.known_at().0))),
                        ("effective_through", s(rec.effective_through().render())),
                        ("reconciled", Json::Bool(rec.is_reconciled())),
                        ("rows", Json::Arr(rows)),
                        ("bands", Json::Arr(bands)),
                        ("item_count", Json::Int(rec.aging().items.len() as i128)),
                    ],
                    &human,
                    digest.as_deref(),
                );
                if let (Some(artifact), Some((bytes, retained))) = (artifact.as_ref(), retained) {
                    notary::emit_report_artifact_for(
                        out,
                        args,
                        artifact,
                        "fa:aging-control-reconciliation:v1",
                        &bytes,
                        &retained,
                        &notary::reconciliation_expectation_json(&request),
                    );
                }
                Ok(())
            } else {
                let (aging, artifact) = if let Some(source) = &source {
                    let certified = book.certify_effective_date_aging_from_source(
                        who,
                        &capability,
                        source,
                        day,
                        &buckets,
                    )??;
                    let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
                    let request = certified.certificate.request()?;
                    (certified.report, Some((artifact, request)))
                } else if certify {
                    let certified = book.certify_effective_date_aging(
                        who,
                        &capability,
                        &fa::AgingRequest {
                            account,
                            effective_through: day,
                            known_at,
                            buckets: buckets.clone(),
                        },
                    )??;
                    let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
                    // The receipt's replay_command carries the request the
                    // certificate binds, so a recipient can retain it apart.
                    let request = certified.certificate.request()?;
                    (certified.report, Some((artifact, request)))
                } else {
                    (
                        book.effective_date_aging(&capability, account, day, known_at, &buckets)??,
                        None,
                    )
                };
                let (artifact, aging_request) = artifact.unzip();
                out.known_at(aging.known_at);
                let units = units_at_known_at(&book, aging.known_at);
                let units = units.as_ref();
                let chart = book.report_accounts_at(aging.known_at, &capability)?;
                let accounts_by_vid: std::collections::BTreeMap<VId, String> =
                    chart.into_iter().map(|r| (r.vid, r.code)).collect();
                if let Some(acc) = account
                    && !accounts_by_vid.contains_key(&acc)
                {
                    return Err(BookError::Registers(
                        fa_registers::RegisterError::InvalidSelection(format!(
                            "unknown account {:032x} at sequence {}",
                            acc.0, aging.known_at.0
                        )),
                    )
                    .into());
                }
                let code_of = |vid: VId| -> Result<&str, Fail> {
                    accounts_by_vid
                        .get(&vid)
                        .map(String::as_str)
                        .ok_or_else(|| {
                            Fail::Internal(format!("aging omits account {:032x}", vid.0))
                        })
                };
                let bands: Vec<Json> = aging
                    .bands
                    .iter()
                    .map(|b| {
                        obj(vec![
                            ("lower_inclusive", Json::Int(i128::from(b.lower_inclusive))),
                            (
                                "upper_inclusive",
                                b.upper_inclusive
                                    .map_or(Json::Null, |u| Json::Int(i128::from(u))),
                            ),
                        ])
                    })
                    .collect();
                let items: Vec<Json> = aging
                    .items
                    .iter()
                    .map(|aged| {
                        let i = &aged.item;
                        let fmt = |m: i128| {
                            render_amount(Amount::new(fa_money::UnitId(i.unit_id), m), units)
                        };
                        Ok(obj(vec![
                            ("entry", s(format!("{:032x}", i.entry.0))),
                            ("ordinal", Json::Int(i128::from(i.ordinal))),
                            ("account", s(code_of(i.account)?)),
                            (
                                "side",
                                s(if i.side == Side::Debit {
                                    "debit"
                                } else {
                                    "credit"
                                }),
                            ),
                            ("effective_date", s(i.effective_date.render())),
                            ("recorded_at", Json::Int(i128::from(i.recorded_at.0))),
                            ("original", s(fmt(i.original)?)),
                            ("applied", s(fmt(i.applied)?)),
                            ("applied_out", s(fmt(i.applied_out)?)),
                            ("open", s(fmt(i.open)?)),
                            ("age_days", Json::Int(i128::from(aged.age_days))),
                            ("bucket", Json::Int(aged.bucket as i128)),
                        ]))
                    })
                    .collect::<Result<_, Fail>>()?;
                let cells: Vec<Json> = aging
                    .cells
                    .iter()
                    .map(|c| {
                        let unit_code =
                            registered_unit_code(fa_money::UnitId(c.unit_id), units)?.to_string();
                        let fmt = |m: i128| {
                            render_amount(Amount::new(fa_money::UnitId(c.unit_id), m), units)
                        };
                        Ok(obj(vec![
                            ("account", s(code_of(c.account)?)),
                            ("unit", s(&unit_code)),
                            ("bucket", Json::Int(c.bucket as i128)),
                            ("debits", s(fmt(c.amounts.debits)?)),
                            ("credits", s(fmt(c.amounts.credits)?)),
                            ("item_count", Json::Int(i128::from(c.amounts.item_count))),
                        ]))
                    })
                    .collect::<Result<_, Fail>>()?;
                let totals: Vec<Json> = aging
                    .totals
                    .iter()
                    .map(|t| {
                        let unit_code =
                            registered_unit_code(fa_money::UnitId(t.unit_id), units)?.to_string();
                        let fmt = |m: i128| {
                            render_amount(Amount::new(fa_money::UnitId(t.unit_id), m), units)
                        };
                        Ok(obj(vec![
                            ("account", s(code_of(t.account)?)),
                            ("unit", s(&unit_code)),
                            ("debits", s(fmt(t.amounts.debits)?)),
                            ("credits", s(fmt(t.amounts.credits)?)),
                            ("item_count", Json::Int(i128::from(t.amounts.item_count))),
                        ]))
                    })
                    .collect::<Result<_, Fail>>()?;
                let human = format!(
                    "effective-date aging through {}: {} open item(s) across {} cell(s)",
                    aging.effective_through.render(),
                    aging.items.len(),
                    aging.cells.len()
                );
                let retained = artifact
                    .as_ref()
                    .map(|artifact| {
                        notary::retain_report_artifact(
                            &mut book,
                            &ctx.files,
                            args,
                            artifact,
                            &capability,
                        )
                    })
                    .transpose()?;
                let digest = artifact.as_ref().map(|artifact| hex(artifact.digest()));
                out.event_with_certificate(
                    "aging",
                    vec![
                        // The report's own selection: a saved open-items
                        // source fixes it even when no --account is stated.
                        (
                            "account",
                            aging
                                .account
                                .map(code_of)
                                .transpose()?
                                .map_or(Json::Null, s),
                        ),
                        ("known_at", Json::Int(i128::from(aging.known_at.0))),
                        ("effective_through", s(aging.effective_through.render())),
                        ("bands", Json::Arr(bands)),
                        ("items", Json::Arr(items)),
                        ("cells", Json::Arr(cells)),
                        ("totals", Json::Arr(totals)),
                    ],
                    &human,
                    digest.as_deref(),
                );
                if let (Some(artifact), Some((bytes, retained)), Some(request)) =
                    (artifact.as_ref(), retained, aging_request.as_ref())
                {
                    notary::emit_report_artifact_for(
                        out,
                        args,
                        artifact,
                        "fa:effective-date-aging:v1",
                        &bytes,
                        &retained,
                        &notary::aging_expectation_json(request),
                    );
                }
                Ok(())
            }
        }
        Some("cash-flow") => {
            if args.positional.len() != 2 {
                return Err(usage(
                    "unexpected gl cash-flow argument",
                    "fa gl cash-flow --account <code> --from YYYY-MM-DD --to YYYY-MM-DD --policy <file.json|-> --book <dir>",
                ));
            }
            let mut book = open_gl_book(
                &mut ctx.books,
                args,
                files,
                out,
                who,
                &capability,
                certify,
                prefix_read,
            )?;
            for flag in ["--policy", "--policy-name"] {
                if args.flag_all(flag).len() > 1 {
                    return Err(usage(
                        format!("{flag} may be supplied only once"),
                        "select one --policy file or one --policy-name",
                    ));
                }
            }
            let mut req = parse_gl_scope(
                args,
                &book,
                &capability,
                out,
                "cash-flow",
                "fa gl cash-flow --account 1000 --from 2026-03-01 --to 2026-03-31 --policy-name <name> --book <dir>",
            )?;
            book.prepare_report_history(who, &capability, req.known_at)??;
            // Pin both the classification version and all report inputs to one
            // recorded frontier. The selector rejects an effective version
            // boundary anywhere inside the complete reporting interval.
            let activation = if let Some(name) = args.flag("--policy-name") {
                let scope = book.read_scope(who, &capability)??;
                let at = scope.admit_whole_book(req.known_at)??;
                req.known_at = Some(at);
                Some(crate::cash_policy::select(
                    &scope,
                    name,
                    req.effective_from,
                    req.effective_through,
                    at,
                )?)
            } else {
                None
            };
            if activation.is_some() && !args.switch("--indirect") && args.flag("--policy").is_some()
            {
                return Err(usage(
                    "a named direct policy cannot be combined with a report-specific --policy",
                    "use --policy-name alone, or --indirect with a strict adjustments-only --policy document",
                ));
            }
            let policy_doc = match args.flag("--policy") {
                Some(path) => crate::json::parse(&ctx.files.read_text(path)?).map_err(|error| {
                    usage(
                        format!("invalid cash-flow policy JSON: {error}"),
                        "pass a valid JSON object for --policy",
                    )
                })?,
                None if activation.is_some() => obj(vec![("adjustments", Json::Arr(Vec::new()))]),
                None => {
                    return Err(usage(
                        "cash flow requires --policy <file.json|-> or --policy-name <activated-name>",
                        "fa gl cash-flow --account 1000 --from YYYY-MM-DD --to YYYY-MM-DD --policy-name <name>",
                    ));
                }
            };
            // Each richer policy format has an explicit selector. Its strict
            // parser rejects fields from the other formats rather than ignoring
            // a classification input supplied in the wrong shape.
            let splits = policy_doc.get("splits").is_some();
            let rules = policy_doc.get("account_rules").is_some();
            if activation.is_some() {
                crate::cash_policy::validate_adjustments(&policy_doc)?;
            } else if splits {
                validate_cash_flow_split_policy_fields(&policy_doc, args.switch("--indirect"))?;
            } else if rules {
                validate_cash_flow_rules_policy_fields(&policy_doc, args.switch("--indirect"))?;
            } else {
                validate_cash_flow_policy_fields(&policy_doc, args.switch("--indirect"))?;
            }
            if args.switch("--indirect") {
                let income_periods: Vec<String> = args
                    .flag_all("--income-period")
                    .into_iter()
                    .flat_map(|s| s.split(','))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                if income_periods.is_empty() {
                    return Err(usage(
                        "--indirect requires at least one --income-period <code>",
                        "fa gl cash-flow --indirect --income-period FY2026-P03 --account 1000 --from 2026-03-01 --to 2026-03-31 --policy policy.json --book <dir>",
                    ));
                }
                let (cash_policy_name, indirect_def) = parse_indirect_cash_flow_definition(
                    &policy_doc,
                    activation
                        .as_ref()
                        .map_or("indirect-cash-flow", |active| active.policy.name.as_str()),
                )?;
                let cash_def = if let Some(active) = &activation {
                    fa::CashFlowBasisDefinition::Policy(active.policy.clone())
                } else {
                    parse_indirect_cash_flow_basis(
                        &policy_doc,
                        &book,
                        who,
                        &capability,
                        &mut req,
                        &cash_policy_name,
                        Fail::Refusal,
                    )?
                };
                let mut request = IndirectCashFlowRequest {
                    cash: req,
                    cash_definition: cash_def,
                    income_periods: income_periods.clone(),
                    definition: indirect_def,
                };
                let (report, artifact) = if certify {
                    let certified =
                        book.certify_indirect_cash_flow(who, &capability, &request)??;
                    request.cash.known_at = Some(certified.certificate().known_at());
                    let artifact = fa::ReportArtifact::try_from(certified.certificate())?;
                    (certified.report().clone(), Some(artifact))
                } else {
                    let scope = book.read_scope(who, &capability)??;
                    (scope.indirect_cash_flow(&request)??, None)
                };
                let source = report.cash().source();
                out.known_at(source.known_at());
                let units = units_at_known_at(&book, source.known_at());
                let units = units.as_ref();
                let cash_accounts: Vec<Json> =
                    source.accounts().iter().map(|a| s(&a.code)).collect();
                let mut accounts_by_id: std::collections::BTreeMap<u128, String> = source
                    .accounts()
                    .iter()
                    .map(|a| (a.id, a.code.clone()))
                    .collect();
                if let Some(nc) = report.non_cash_source() {
                    for a in nc.accounts() {
                        accounts_by_id.entry(a.id).or_insert_with(|| a.code.clone());
                    }
                }
                let unit_rows: Vec<Json> = report
                    .units()
                    .iter()
                    .map(|u| {
                        let unit_code =
                            registered_unit_code(fa_money::UnitId(u.unit_id), units)?.to_string();
                        let fmt = |m: i128| {
                            render_amount(Amount::new(fa_money::UnitId(u.unit_id), m), units)
                        };
                        Ok(obj(vec![
                            ("unit", s(&unit_code)),
                            ("net_income", s(fmt(u.net_income)?)),
                            ("non_cash", s(fmt(u.non_cash)?)),
                            ("working_capital", s(fmt(u.working_capital)?)),
                            ("non_operating", s(fmt(u.non_operating)?)),
                            ("operating", s(fmt(u.operating)?)),
                            ("direct_operating", s(fmt(u.direct_operating)?)),
                            ("operating_residual", s(fmt(u.operating_residual)?)),
                            ("opening", s(fmt(u.opening)?)),
                            ("investing", s(fmt(u.investing)?)),
                            ("financing", s(fmt(u.financing)?)),
                            ("exchange_effects", s(fmt(u.exchange_effects)?)),
                            ("net_change", s(fmt(u.net_change)?)),
                            ("closing", s(fmt(u.closing)?)),
                        ]))
                    })
                    .collect::<Result<_, Fail>>()?;
                let contributions: Vec<Json> = report
                    .contributions()
                    .iter()
                    .map(|c| {
                        let unit_code =
                            registered_unit_code(fa_money::UnitId(c.unit_id), units)?.to_string();
                        let fmt = |m: i128| {
                            render_amount(Amount::new(fa_money::UnitId(c.unit_id), m), units)
                        };
                        let acc_code = accounts_by_id
                            .get(&c.account_id)
                            .cloned()
                            .unwrap_or_else(|| format!("{:032x}", c.account_id));
                        Ok(obj(vec![
                            ("entry_digest", s(hex(&c.entry_digest))),
                            ("leg_index", Json::Int(i128::from(c.leg_index))),
                            ("account", s(&acc_code)),
                            ("account_vid", s(format!("{:032x}", c.account_id))),
                            ("unit", s(&unit_code)),
                            ("amount", s(fmt(c.amount)?)),
                        ]))
                    })
                    .collect::<Result<_, Fail>>()?;
                let human = format!(
                    "indirect cash flow `{}` ({}..={}): {} unit(s), {} adjustment contribution(s)",
                    report.definition().name,
                    source.effective_from().render(),
                    source.effective_through().render(),
                    report.units().len(),
                    report.contributions().len()
                );
                // Split replay transport needs the original leg units. Check
                // every complete expectation before retaining or writing bytes.
                let expected = artifact
                    .as_ref()
                    .map(|_| notary::indirect_expectation_json(&request, report.cash(), units))
                    .transpose()?;
                let retained = artifact
                    .as_ref()
                    .map(|artifact| {
                        notary::retain_report_artifact_for(
                            &mut book,
                            &ctx.files,
                            args,
                            artifact,
                            &capability,
                            fa::ReportArtifactExpectation::IndirectCashFlow(&request),
                        )
                    })
                    .transpose()?;
                let digest = artifact.as_ref().map(|artifact| hex(artifact.digest()));
                if let Some(active) = &activation {
                    crate::cash_policy::emit_selected(
                        out,
                        active,
                        source.effective_from(),
                        source.effective_through(),
                        source.known_at(),
                    );
                }
                out.event_with_certificate(
                    "indirect_cash_flow",
                    vec![
                        ("policy", s(&report.definition().name)),
                        ("cash_policy", s(report.cash().definition_name())),
                        ("label", s(source.label())),
                        ("known_at", Json::Int(i128::from(source.known_at().0))),
                        ("effective_from", s(source.effective_from().render())),
                        ("effective_through", s(source.effective_through().render())),
                        (
                            "income_periods",
                            Json::Arr(income_periods.iter().map(s).collect()),
                        ),
                        ("cash_accounts", Json::Arr(cash_accounts)),
                        ("units", Json::Arr(unit_rows)),
                        ("contributions", Json::Arr(contributions)),
                    ],
                    &human,
                    digest.as_deref(),
                );
                if let (Some(artifact), Some((bytes, retained)), Some(expected)) =
                    (artifact.as_ref(), retained, expected)
                {
                    notary::emit_report_artifact_for(
                        out,
                        args,
                        artifact,
                        report.format(),
                        &bytes,
                        &retained,
                        &expected,
                    );
                }
                Ok(())
            } else if splits {
                let hist_units = req.known_at.map(|seq| units_at_known_at(&book, seq));
                let split_units = hist_units.as_deref().unwrap_or(&book.context().units);
                let parsed = parse_cash_flow_splits(
                    &policy_doc,
                    book.context().book_id,
                    &req.accounts,
                    "cash-flow",
                    split_units,
                )?;
                gl_split_cash_flow(
                    out,
                    &ctx.files,
                    args,
                    &mut book,
                    who,
                    &capability,
                    certify,
                    req,
                    parsed,
                )
            } else if rules || activation.is_some() {
                let policy = match &activation {
                    Some(active) => active.policy.clone(),
                    None => parse_cash_flow_rules_policy(
                        &policy_doc,
                        book.context().book_id,
                        &req.accounts,
                        "cash-flow",
                    )?,
                };
                gl_policy_cash_flow(
                    out,
                    &ctx.files,
                    args,
                    &mut book,
                    who,
                    &capability,
                    certify,
                    req,
                    policy,
                    activation.as_ref(),
                )
            } else {
                let cash_def = parse_cash_flow_definition(
                    &policy_doc,
                    book.context().book_id,
                    &req.accounts,
                    "cash-flow",
                )?;
                let (cf, artifact) = if certify {
                    let certified = book.certify_cash_flow(who, &capability, &req, &cash_def)??;
                    req.known_at = Some(certified.certificate().known_at());
                    let artifact = fa::ReportArtifact::try_from(certified.certificate())?;
                    (certified.report().clone(), Some(artifact))
                } else {
                    let scope = book.read_scope(who, &capability)??;
                    (scope.cash_flow(&req, &cash_def)??, None)
                };
                let source = cf.source();
                out.known_at(source.known_at());
                let units = units_at_known_at(&book, source.known_at());
                let units = units.as_ref();
                let cash_accounts: Vec<Json> =
                    source.accounts().iter().map(|a| s(&a.code)).collect();
                let unit_rows = cash_flow_units_json(cf.units(), units)?;
                let human = format!(
                    "cash flow `{}` ({}..={}): {} unit(s)",
                    cf.definition().name,
                    source.effective_from().render(),
                    source.effective_through().render(),
                    cf.units().len()
                );
                let retained = artifact
                    .as_ref()
                    .map(|artifact| {
                        notary::retain_report_artifact_for(
                            &mut book,
                            &ctx.files,
                            args,
                            artifact,
                            &capability,
                            fa::ReportArtifactExpectation::CashFlow {
                                request: &req,
                                definition: &cash_def,
                            },
                        )
                    })
                    .transpose()?;
                let digest = artifact.as_ref().map(|artifact| hex(artifact.digest()));
                out.event_with_certificate(
                    "cash_flow",
                    vec![
                        ("policy", s(&cf.definition().name)),
                        ("label", s(source.label())),
                        ("known_at", Json::Int(i128::from(source.known_at().0))),
                        ("effective_from", s(source.effective_from().render())),
                        ("effective_through", s(source.effective_through().render())),
                        ("cash_accounts", Json::Arr(cash_accounts)),
                        ("units", Json::Arr(unit_rows)),
                    ],
                    &human,
                    digest.as_deref(),
                );
                if let (Some(artifact), Some((bytes, retained))) = (artifact.as_ref(), retained) {
                    notary::emit_report_artifact_for(
                        out,
                        args,
                        artifact,
                        fa::CASH_FLOW_FORMAT,
                        &bytes,
                        &retained,
                        &notary::cash_flow_expectation_json(&req, &cash_def),
                    );
                }
                Ok(())
            }
        }
        Some("lots") => {
            if args.positional.len() != 2 {
                return Err(usage(
                    "unexpected gl lots argument",
                    "fa gl lots --account <code> [--as-of YYYY-MM-DD] [--as-known-at HEAD|<seq>] [--certify | --certificate-out <new-file>] --book <dir>",
                ));
            }
            for flag in ["--account", "--as-of", "--as-known-at"] {
                if args.flag_all(flag).len() > 1 {
                    return Err(usage(
                        format!("{flag} may be supplied only once for a lot schedule"),
                        "fa gl lots --account <code> [--as-of YYYY-MM-DD] [--as-known-at <seq>] --book <dir>",
                    ));
                }
            }
            if let Some(flag) = [
                "--unit",
                "--from",
                "--to",
                "--label",
                "--bucket",
                "--policy",
                "--income-period",
            ]
            .into_iter()
            .find(|flag| args.flag(flag).is_some())
            .or_else(|| {
                ["--reconcile", "--all-posting", "--indirect"]
                    .into_iter()
                    .find(|flag| args.switch(flag))
            }) {
                return Err(usage(
                    format!("{flag} does not select a lot schedule"),
                    "gl lots selects one --account, optional --as-of cutoff, and --as-known-at prefix; it includes every supported native quantity and cost on that account",
                ));
            }
            if certify
                && args
                    .flag("--as-known-at")
                    .is_some_and(|value| value != "HEAD" && value.parse::<u64>().is_err())
            {
                return Err(usage(
                    "lot certificates bind a recorded sequence; instant-resolution evidence is not part of this certificate format",
                    "run gl lots at the instant without certification, then certify its resolved_seq with --as-known-at <sequence>",
                ));
            }
            if certify
                && [
                    "--relieve",
                    "--law",
                    "--regime",
                    "--rounding-law",
                    "--target",
                    "--dimension",
                ]
                .iter()
                .any(|flag| args.flag(flag).is_some())
            {
                return Err(usage(
                    "a certified lot schedule cannot include an advisory disposal plan",
                    "use gl lots --certify for the schedule, or gl lots --relieve <amount> --law <law> for a separate disposal preview",
                ));
            }
            let account_code = args.require(
                "--account",
                "<code> (an AnyUnit lot-tracked account such as 1400)",
            )?;
            let mut book = open_gl_book(
                &mut ctx.books,
                args,
                files,
                out,
                who,
                &capability,
                certify,
                prefix_read,
            )?;
            let account = account_vid(book.context().book_id, account_code);
            let effective_through = match args.flag("--as-of") {
                Some(as_of) => {
                    let day = DateDay::parse(as_of).map_err(|e| {
                        usage(
                            format!("{e}; --as-of requires a civil date"),
                            "--as-of YYYY-MM-DD",
                        )
                    })?;
                    out.effective(format!("as-of:{day}"));
                    Some(day)
                }
                None => None,
            };
            let (known_at, _) = known_at_flag(args, &book, out, &capability)?;
            book.prepare_report_history(who, &capability, known_at)??;
            let (report, artifact, expected) = if certify {
                let certified = book.certify_lots(
                    who,
                    &capability,
                    &fa::LotsRequest {
                        account,
                        effective_through,
                        known_at,
                    },
                )??;
                let expected = certified.certificate.request()?;
                let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
                (certified.report, Some(artifact), Some(expected))
            } else {
                (
                    book.lots(&capability, account, effective_through, known_at)??,
                    None,
                    None,
                )
            };
            out.known_at(report.known_at);
            let units = units_at_known_at(&book, report.known_at);
            let units = units.as_ref();

            let disposal_plan = if let Some(relieve_str) = args.flag("--relieve") {
                let quantity = match effective_through {
                    Some(day) => fa_journal::parse_amount_on(
                        &book.context().units,
                        book.unit_cutovers(),
                        relieve_str,
                        day,
                    ),
                    None => Amount::parse(relieve_str, units),
                }
                .map_err(|e| {
                    usage(
                        format!("invalid --relieve amount `{relieve_str}`: {e}"),
                        "--relieve \"10.00000000 BTC\"",
                    )
                })?;
                let law_str = args.require("--law", "FIFO|LIFO|SpecificId|WeightedAverage")?;
                let law = fa_money::LotLaw::from_name(law_str).ok_or_else(|| {
                    usage(
                        format!("unknown lot law `{law_str}`"),
                        "--law FIFO|LIFO|SpecificId|WeightedAverage",
                    )
                })?;
                let regime = match args.flag("--regime") {
                    Some(r) => fa_money::AccountingRegime::parse(r).ok_or_else(|| {
                        usage(
                            format!("unknown accounting regime `{r}`"),
                            "--regime US-GAAP|US-TAX|IFRS",
                        )
                    })?,
                    None => fa_money::AccountingRegime::UsGaap,
                };
                let rounding_law = match args.flag("--rounding-law") {
                    Some(rl) => fa_money::RoundingLaw::from_name(rl).ok_or_else(|| {
                        usage(
                            format!("unknown rounding law `{rl}`"),
                            "--rounding-law HalfEven|HalfUp|Down|Up|Ceiling|Floor",
                        )
                    })?,
                    None => fa_money::RoundingLaw::HalfEven,
                };
                let mut targets = Vec::new();
                for raw in args.flag_all("--target") {
                    let (vid_str, ord) =
                        if let Some((v, o)) = raw.split_once(':').or_else(|| raw.split_once('/')) {
                            let ord = o.parse::<u16>().map_err(|_| {
                                usage(
                                    format!("invalid target ordinal in `{raw}`"),
                                    "--target <32-hex-vid>[:<ordinal>]",
                                )
                            })?;
                            (v, ord)
                        } else {
                            (raw, 0u16)
                        };
                    let vid = parse_vid(vid_str, "--target")?;
                    targets.push((vid, ord));
                }
                let plan = report
                    .plan_disposal(&fa::LotDisposalRequest {
                        quantity,
                        dimensions: crate::lots::dimensions(args, book.context().book_id)?,
                        law,
                        regime,
                        rounding_law,
                        targets,
                    })
                    .map_err(|e| match e {
                        fa_money::LotError::OverRelief {
                            requested,
                            open_quantity,
                        } => {
                            let req_fmt =
                                render_amount(Amount::new(quantity.unit, requested), units)
                                    .unwrap_or_else(|_| requested.to_string());
                            let open_fmt =
                                render_amount(Amount::new(quantity.unit, open_quantity), units)
                                    .unwrap_or_else(|_| open_quantity.to_string());
                            Refusal::new(
                                fa_journal::refusal::code::OVER_APPLICATION,
                                exit::REFUSAL,
                                format!(
                                    "lot over-relief refused: requested {req_fmt}, but only {open_fmt} is open on `{account_code}`"
                                ),
                                "plan §6.5 (lot over-relief is refused naming open_quantity)",
                                format!("relieve at most {open_fmt}"),
                            )
                            .into()
                        }
                        fa_money::LotError::RegimeRefused {
                            law,
                            regime,
                            citation,
                        } => Refusal::new(
                            fa_journal::refusal::code::SETTLE_SHAPE,
                            exit::REFUSAL,
                            format!(
                                "lot law `{law}` is refused in `{regime}` books ({citation})"
                            ),
                            citation,
                            "choose FIFO, SpecificId, or WeightedAverage under IFRS",
                        )
                        .into(),
                        fa_money::LotError::UnknownTarget {
                            entry_id,
                            qty_ordinal,
                        } => Refusal::new(
                            fa_journal::refusal::code::SETTLE_TARGET,
                            exit::REFUSAL,
                            format!(
                                "unknown lot target {:032x}:{qty_ordinal} on `{account_code}`",
                                entry_id
                            ),
                            "plan §6.5 (SpecificId targets must name open lots on the account)",
                            format!("run `fa gl lots --account {account_code}` to list open lots"),
                        )
                        .into(),
                        other => usage(other.to_string(), "fa gl lots --help"),
                    })?;
                let slices: Vec<Json> = plan
                    .slices
                    .iter()
                    .map(|sl| {
                        Ok(obj(vec![
                            ("entry", s(format!("{:032x}", sl.entry.0))),
                            ("entry_digest", s(hex(&sl.entry_digest))),
                            ("qty_ordinal", Json::Int(i128::from(sl.qty_ordinal))),
                            ("cost_ordinal", Json::Int(i128::from(sl.cost_ordinal))),
                            ("effective_date", s(sl.effective_date.render())),
                            ("recorded_at", Json::Int(i128::from(sl.recorded_at.0))),
                            (
                                "quantity_relieved",
                                s(render_amount(sl.quantity_relieved, units)?),
                            ),
                            ("cost_relieved", s(render_amount(sl.cost_relieved, units)?)),
                            (
                                "open_quantity_before",
                                s(render_amount(sl.open_quantity_before, units)?),
                            ),
                            (
                                "open_quantity_after",
                                s(render_amount(sl.open_quantity_after, units)?),
                            ),
                            (
                                "open_cost_before",
                                s(render_amount(sl.open_cost_before, units)?),
                            ),
                            (
                                "open_cost_after",
                                s(render_amount(sl.open_cost_after, units)?),
                            ),
                        ]))
                    })
                    .collect::<Result<_, Fail>>()?;
                Some(obj(vec![
                    ("law", s(plan.law.name())),
                    ("dimensions", plan_dimensions_json(&plan.dimensions)),
                    ("regime", s(plan.regime.as_str())),
                    ("rounding_law", s(plan.rounding_law.name())),
                    (
                        "total_quantity",
                        s(render_amount(plan.total_quantity, units)?),
                    ),
                    ("total_cost", s(render_amount(plan.total_cost, units)?)),
                    (
                        "wac_residual_numerator",
                        Json::Int(plan.wac_residual_numerator),
                    ),
                    ("slices", Json::Arr(slices)),
                ]))
            } else {
                if args.flag("--law").is_some()
                    || args.flag("--regime").is_some()
                    || args.flag("--rounding-law").is_some()
                    || !args.flag_all("--target").is_empty()
                    || !args.flag_all("--dimension").is_empty()
                {
                    return Err(usage(
                        "--law, --regime, --rounding-law, --target, and --dimension require --relieve <amount>",
                        "fa gl lots --account 1400 --relieve \"10.00000000 BTC\" --law FIFO --book <dir>",
                    ));
                }
                None
            };

            let retained = match (&artifact, &expected) {
                (Some(artifact), Some(expected)) => Some(notary::retain_report_artifact_for(
                    &mut book,
                    &ctx.files,
                    args,
                    artifact,
                    &capability,
                    fa::ReportArtifactExpectation::Lots(expected),
                )?),
                _ => None,
            };
            let digest = artifact.as_ref().map(|artifact| hex(artifact.digest()));
            crate::lots::render(out, &book, &report, disposal_plan, digest.as_deref())?;
            if let (Some(artifact), Some((bytes, retained)), Some(expected)) =
                (artifact.as_ref(), retained, expected.as_ref())
            {
                notary::emit_report_artifact_for(
                    out,
                    args,
                    artifact,
                    if report.dimensioned {
                        "fa:lots:v2"
                    } else {
                        "fa:lots:v1"
                    },
                    &bytes,
                    &retained,
                    &notary::lots_expectation_json(expected),
                );
            }
            Ok(())
        }
        other => Err(unhandled("gl", other)),
    }
}
