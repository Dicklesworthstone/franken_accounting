//! `fa statement` commands, lint, certificate diffs/traces, and presentation
//! rounding helpers (fa-r8zg.5).

use std::collections::BTreeSet;

use fa::book::Book;
use fa::{
    ReportSelection, Statement, StatementDefinition, StatementDiffRequest, StatementEntryEvent,
    StatementSelection, StatementTraceRequest,
};
use fa_journal::{Capability, exit};
use fa_model::AccountType;
use fa_money::Amount;
use fgdb_types::CommitSeq;

use crate::args::Args;
use crate::json::{Json, obj, s};
use crate::notary;

use super::bound_admission::stray_word;
use super::{
    Ctx, Fail, Files, Out, admit_direct_certification, amount_corruption, emit_rendering, hex,
    known_at_read_flag, periods_selector, prepare_certificate_history,
    prepare_native_certificate_history, registered_unit_code, render_amount, render_ir,
    render_request, statement_equity_diff_from_certificates, statement_equity_roll_forward,
    statement_render_fail, unit_format_specs, units_at_known_at, usage, write_rendering,
};

pub(crate) fn resolve_statement_selector(
    calendar: &fa_time::FiscalCalendar,
    raw: &str,
) -> Result<fa_time::ResolvedPeriodSelector, Fail> {
    fa_time::resolve_period_selector(calendar, raw).map_err(|err| {
        let fix = match &err {
            fa_time::PeriodSelectorError::UnsupportedQuarter {
                suggested_range,
                full_year_range,
                ..
            } => format!(
                "use an explicit period range instead: --for {suggested_range} (or full year --for {full_year_range})"
            ),
            fa_time::PeriodSelectorError::ReversedRange { start, end, .. } => format!(
                "put the earlier period first: --for {end}..{start}"
            ),
            _ => "select a period (FY2026-P03), quarter (FY2026-Q1), fiscal year (FY2026), or range (FY2026-P01..FY2026-P06); `fa period list --json` lists available periods".to_string(),
        };
        Fail::Refusal(fa_journal::Refusal::new(
            fa::statements::STATEMENT_INVALID,
            exit::REFUSAL,
            err.to_string(),
            "plan §7.2 / §12.5 (period selectors resolve deterministically through the book's calendar)",
            fix,
        ))
    })
}

/// Resolve a `--for` or `--compare` selector against `calendar`. For a plain
/// unknown single period code, fall back to `[raw]` so scope-caveat admission
/// still runs before unknown-period lookup preserves Doctrine 8 ordering.
pub(crate) fn expand_statement_selector(
    calendar: &fa_time::FiscalCalendar,
    raw: &str,
) -> Result<(Vec<String>, Option<String>), Fail> {
    match resolve_statement_selector(calendar, raw) {
        Ok(resolved) => {
            let last_chronological = resolved.periods.last().cloned();
            let mut periods = resolved.periods;
            periods.sort();
            periods.dedup();
            Ok((periods, last_chronological))
        }
        Err(err) => {
            let is_compound = raw.contains("..")
                || raw
                    .strip_prefix("FY")
                    .is_some_and(|rest| !rest.contains('-') || rest.contains("-Q"));
            if is_compound {
                Err(err)
            } else {
                Ok((vec![raw.to_string()], Some(raw.to_string())))
            }
        }
    }
}

/// Where a restatement view pins a statement over more than one period (plan
/// §7.4, `fa-r8zg.35`): the first issuance of exactly those periods and, for
/// `--as-originally-reported` without one, the first Lock of the last period.
/// The issuance of one month never speaks for the quarter or year it ends.
pub(super) fn reported_range(
    book: &Book,
    capability: &Capability,
    view: &crate::issuance::ReportedView,
    selector: &str,
    periods: &[String],
    last: &str,
) -> Result<(CommitSeq, Option<fa::ReportCertificate>), Fail> {
    use crate::issuance::ReportedView;
    let wanted: BTreeSet<&str> = periods.iter().map(String::as_str).collect();
    let is_range =
        |columns: &[String]| columns.iter().map(String::as_str).collect::<BTreeSet<_>>() == wanted;
    let columns = |source: &fa::ReportCertificate| -> Result<(bool, bool), Fail> {
        let selection = source
            .selection
            .statement_metadata()
            .map_err(|error| Fail::Internal(format!("reported statement: {error}")))?
            .ok_or_else(|| Fail::Internal("a reported statement has no periods".into()))?;
        Ok((is_range(selection.periods), is_range(selection.comparative)))
    };
    if let ReportedView::ReportedIn(certificate) = view {
        let source = book.reported_statement(capability, certificate, last)??;
        let (primary, comparative) = columns(&source)?;
        if !primary && !comparative {
            return Err(fa_journal::issuance::not_reported_in(format!(
                "certificate {} reports `{last}`, not `{selector}` as one column",
                hex(certificate)
            ))
            .into());
        }
        return Ok((source.known_at, Some(source)));
    }
    let mut issued = Vec::new();
    for period in periods {
        issued.extend(book.statement_issuances(capability, Some(period))??);
    }
    issued.sort_by_key(|record| record.recorded_at);
    for record in issued {
        if let ReportedView::IssuedTo(audience) = view
            && record.issuance.issued_to != *audience
        {
            continue;
        }
        let source = match book.reported_statement(
            capability,
            &record.issuance.certificate,
            &record.issuance.period,
        )? {
            Ok(source) => source,
            // A cash flow or another supplementary certificate.
            Err(refusal) if refusal.code == fa_journal::refusal::code::NOT_REPORTED_IN => continue,
            Err(refusal) => return Err(refusal.into()),
        };
        if columns(&source)?.0 {
            return Ok((source.known_at, Some(source)));
        }
    }
    let issue = format!(
        "`fa statement issue --certificate C:<oid> --for {last} --issued-to <audience> --dry-run`"
    );
    if let ReportedView::IssuedTo(audience) = view {
        return Err(fa_journal::Refusal::new(
            fa_journal::refusal::code::NOT_ISSUED_TO,
            exit::REFUSAL,
            format!(
                "`{selector}` has no statement issuance to {} that covers exactly those periods",
                audience.name()
            ),
            "plan §7.4 (AS ISSUED TO <audience> selects a specific issuance; one month's never stands for a range)",
            format!(
                "list what was issued with `fa statement issuances --for {last} --json`; record a certified statement of the whole range with {issue}"
            ),
        )
        .into());
    }
    book.period_transitions(capability, last)??
        .into_iter()
        .find(|transition| transition.to == fa_time::PeriodState::Locked)
        .map(|lock| (lock.recorded_at, None))
        .ok_or_else(|| {
            fa_journal::Refusal::new(
                fa_journal::refusal::code::NOT_ORIGINALLY_REPORTED,
                exit::REFUSAL,
                format!(
                    "`{selector}` was never issued as one statement and its last period `{last}` was never locked, so nothing was originally reported"
                ),
                "plan §7.4 (AS ORIGINALLY REPORTED pins the first issuance of the range, else the first Lock of its last period)",
                format!(
                    "read it as currently stated (omit --as-originally-reported); record a certified statement of the whole range with {issue}; or lock the last period once it is final: fa period lock {last} --reason AuditComplete --yes"
                ),
            )
            .into()
        })
}

/// `fa statement lint --definition <name> [--as-known-at HEAD|<seq>]`: does
/// the definition partition the chart a statement folds at that frontier
/// (plan §12.1, FA-INV-04)? Findings are data (`clean`), never a refusal.
fn statement_lint(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str = "fa statement lint --definition us_gaap_small_company_balance_sheet [--as-known-at <seq>] --json";
    for flag in [
        "--for",
        "--compare",
        "--before",
        "--after",
        "--max-publications",
        "--certificate-out",
        "--branch",
        "--before-certificate",
        "--after-certificate",
        "--from-diff",
        "--certificate",
        "--issued-to",
        "--document",
        "--key",
        "--date",
        "--plan",
        "--approval",
        "--render",
        "--out",
    ] {
        if args.flag(flag).is_some() {
            return Err(usage(
                format!("{flag} does not apply to `fa statement lint`, which reads the chart"),
                EXAMPLE,
            ));
        }
    }
    for switch in ["--certify", "--as-originally-reported", "--dry-run"] {
        if args.switch(switch) {
            return Err(usage(
                format!("{switch} does not apply to `fa statement lint`"),
                EXAMPLE,
            ));
        }
    }
    if args.flag_all("--definition").len() != 1 {
        return Err(usage(
            format!(
                "statement lint takes exactly one --definition: {}",
                fa::statements::LINTABLE_DEFINITIONS.join(", ")
            ),
            EXAMPLE,
        ));
    }
    let definition = args.require("--definition", "the definition to lint")?;
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let mut admitted_at = None;
    let book = ctx.books.open_admitted_unstamped(args, |book| {
        let scope = book.read_scope(who, &cap)??;
        let (requested, _) = known_at_read_flag(args, book, &ctx.out, &cap)?;
        let at = scope.admit_whole_book(requested)??;
        if let Some(seq) = requested
            && book.is_future_recorded_seq(&cap, seq)??
        {
            return Err(Fail::Refusal(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::exit::USAGE,
                "chart history cannot select a future recorded sequence",
                "plan §4.3 (journaled chart history)",
                "select an existing recorded sequence",
            )));
        }
        admitted_at = Some(at);
        Ok(())
    })?;
    let at =
        admitted_at.ok_or_else(|| Fail::Internal("statement lint known-at is missing".into()))?;
    let report = book.lint_statement(definition, at, &cap)??;
    ctx.out.at_prefix(&book, at);
    render_statement_lint(ctx, &report, at)
}

pub(crate) fn render_statement_lint(
    ctx: &mut Ctx<'_>,
    report: &fa::StatementLintReport,
    at: CommitSeq,
) -> Result<(), Fail> {
    let definition = &report.definition_name;
    let strings = |items: &[String]| Json::Arr(items.iter().map(s).collect());
    let clean = report.is_clean();
    let mut human = if clean {
        format!(
            "{definition} partitions the chart at {}: {} covered leaves, each mapped once",
            at.0, report.covered_leaf_count
        )
    } else {
        format!(
            "{definition} does not fit the chart at {}: {} unmapped, {} multiply mapped, {} unknown, {} summary, {} outside coverage, {} of another type, {} on a line their role does not belong on",
            at.0,
            report.unmapped_leaves.len(),
            report.multiply_mapped_leaves.len(),
            report.unknown_referenced_codes.len(),
            report.summary_referenced_codes.len(),
            report.outside_coverage_codes.len(),
            report.mismatched_type_codes.len(),
            report.misrouted_catch_all_absorptions.len()
        )
    };
    if !report.missing_required_roles.is_empty() {
        human.push_str(&format!(
            "\nno account of the chart has a role, and {definition} places accounts by role ({}); fa chart role <account> <role> assigns one",
            report.missing_required_roles.join(", ")
        ));
    }
    if !report.unheld_roles.is_empty() {
        human.push_str(&format!(
            "\nno account has the role that places one on its line: {}",
            report.unheld_roles.join(", ")
        ));
    }
    for absorbed in &report.catch_all_absorptions {
        human.push_str(&format!(
            "\n{} {} is on {}, which takes what no other line claims{}",
            absorbed.account_code,
            absorbed.account_name,
            absorbed.line_code,
            absorbed
                .conflicting_line_roles
                .iter()
                .map(|(line, role)| format!("; its role {role} belongs on {line}"))
                .collect::<String>()
        ));
    }
    ctx.out.event(
        "statement_lint",
        vec![
            ("definition", s(&report.definition_name)),
            ("version", Json::Int(i128::from(report.definition_version))),
            ("definition_digest", s(hex(&report.definition_digest.0))),
            ("known_at", Json::Int(i128::from(at.0))),
            ("clean", Json::Bool(clean)),
            (
                "covered_leaves",
                Json::Int(i128::from(report.covered_leaf_count)),
            ),
            (
                "mapped_leaves",
                Json::Int(i128::from(report.mapped_leaf_count)),
            ),
            ("unmapped_leaves", strings(&report.unmapped_leaves)),
            (
                "multiply_mapped_leaves",
                Json::Arr(
                    report
                        .multiply_mapped_leaves
                        .iter()
                        .map(|(account, lines)| {
                            obj(vec![("account", s(account)), ("lines", strings(lines))])
                        })
                        .collect(),
                ),
            ),
            ("unknown_codes", strings(&report.unknown_referenced_codes)),
            ("summary_codes", strings(&report.summary_referenced_codes)),
            (
                "outside_coverage_codes",
                strings(&report.outside_coverage_codes),
            ),
            (
                "wrong_type_codes",
                Json::Arr(
                    report
                        .mismatched_type_codes
                        .iter()
                        .map(|mismatch| s(&mismatch.code))
                        .collect(),
                ),
            ),
            ("missing_roles", strings(&report.missing_required_roles)),
            ("unheld_roles", strings(&report.unheld_roles)),
            (
                "absorbed",
                Json::Arr(
                    report
                        .catch_all_absorptions
                        .iter()
                        .map(|absorbed| {
                            let belongs_on: Vec<String> = absorbed
                                .conflicting_line_roles
                                .iter()
                                .map(|(line, _)| line.clone())
                                .collect();
                            obj(vec![
                                ("account", s(&absorbed.account_code)),
                                ("name", s(&absorbed.account_name)),
                                ("line", s(&absorbed.line_code)),
                                ("roles", strings(&absorbed.account_roles)),
                                ("belongs_on", strings(&belongs_on)),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("empty_lines", strings(&report.empty_account_lines)),
            (
                "mappings",
                Json::Arr(
                    report
                        .mappings
                        .iter()
                        .map(|(account, line)| {
                            obj(vec![("account", s(account)), ("line", s(line))])
                        })
                        .collect(),
                ),
            ),
            (
                "report_digest",
                s(hex(&report
                    .digest()
                    .map_err(|e| Fail::Internal(format!("statement lint digest: {e}")))?
                    .0)),
            ),
        ],
        &human,
    );
    Ok(())
}

pub(crate) fn statement_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if let Some(flag) = ["--expect", "--request-out"]
        .into_iter()
        .find(|flag| args.flag(flag).is_some())
        && !(args.positional.get(1).is_some_and(|name| name == "diff")
            && (args.flag("--before-certificate").is_some()
                || args.flag("--after-certificate").is_some()))
    {
        return Err(usage(
            format!("{flag} applies to a comparison of two saved equity statements"),
            "fa statement diff --before-certificate C:<before> --after-certificate C:<after> --expect '<equity-roll-forward-diff JSON>' [--request-out <new-file>] [--certify]",
        ));
    }
    if args.positional.len() == 2
        && (matches!(
            args.positional[1].as_str(),
            "template" | "define" | "activate" | "custom"
        ) || (args.positional[1] == "lint" && args.flag("--file").is_some()))
    {
        return crate::custom_statement::command(ctx, args);
    }
    if args.positional.len() == 2
        && args.positional[1] == "trace"
        && args.flag("--from-diff").is_none()
        && args.flag("--before-certificate").is_none()
        && args.flag("--after-certificate").is_none()
        && args
            .flag("--definition")
            .is_some_and(|name| StatementDefinition::embedded(name).is_err())
    {
        return crate::custom_statement::trace(ctx, args);
    }
    if args.flag("--file").is_some()
        || args.flag("--scale-digits").is_some()
        || args.flag("--residual-line").is_some()
        || args.flag("--residual-label").is_some()
    {
        return Err(usage(
            "custom-definition options require statement define, activate, lint --file, or custom",
            "fa statement custom --definition <name> --for <period>",
        ));
    }
    const FORM: &str =
        "fa statement balance-sheet|income-statement --for <period> [--compare <period>] --json";
    if let Some("balance-sheet" | "income-statement") = args.positional.get(1).map(String::as_str)
        && args.positional.len() > 2
    {
        let flag = args.flag("--for").is_none().then_some("--for");
        return Err(stray_word(args, 2, "statement", flag, "", FORM));
    }
    if args.positional.len() != 2 {
        return Err(usage(
            "statement needs a registered definition name, diff|trace, or issue|issuances",
            FORM,
        ));
    }
    let functional = args.switch("--functional");
    if functional
        && matches!(
            args.positional[1].as_str(),
            "issue" | "issuances" | "lint" | "regulatory" | "equity-roll-forward"
        )
    {
        return Err(usage(
            "--functional selects a balance sheet, income statement, statement diff or publication trace; issue a retained functional certificate with statement issue --certificate, and use --branch draft:<name>|scenario:<name> for an uncertified statement review",
            "fa statement balance-sheet --functional --for <period> [--branch draft:<name>|scenario:<name>]",
        ));
    }
    // Statement issuance (plan §12.5, bead fa-wrrw).
    match args.positional[1].as_str() {
        "issue" => return crate::issuance::issue(ctx, args),
        "issuances" => return crate::issuance::issuances(ctx, args),
        "lint" => return statement_lint(ctx, args),
        "regulatory" => return crate::regulatory::statement_regulatory(ctx, args),
        "equity-roll-forward" => return statement_equity_roll_forward(ctx, args),
        _ => {}
    }
    if let Some(flag) = crate::issuance::ISSUE_ONLY
        .iter()
        .find(|flag| crate::issuance::present(args, flag))
    {
        return Err(usage(
            format!("{flag} applies only to `fa statement issue`, never to a statement report"),
            "fa statement issue --certificate C:<oid> --issued-to <audience> --dry-run --json",
        ));
    }
    for flag in [
        "--for",
        "--compare",
        "--definition",
        "--before",
        "--after",
        "--max-publications",
        "--certificate-out",
        "--before-certificate",
        "--after-certificate",
        "--from-diff",
        "--expect",
        "--request-out",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("{flag} may be supplied only once"),
                "fa statement balance-sheet --for FY2026-P03 --compare FY2026-P02 --json",
            ));
        }
    }
    const RENDER_EXAMPLE: &str =
        "fa statement balance-sheet --for FY2026-P03 --render pdf --out balance-sheet.pdf";
    let render = render_request(args, RENDER_EXAMPLE)?;
    let presentation = presentation_request(args)?;
    let from_certificates = ["--before-certificate", "--after-certificate", "--from-diff"]
        .iter()
        .any(|flag| args.flag(flag).is_some());
    if render.is_some()
        && (from_certificates || matches!(args.positional[1].as_str(), "diff" | "trace"))
    {
        return Err(usage(
            "--render renders one statement; a diff or trace is not rendered",
            RENDER_EXAMPLE,
        ));
    }
    if presentation.is_some()
        && (from_certificates || matches!(args.positional[1].as_str(), "diff" | "trace"))
    {
        return Err(usage(
            "--present-in presents one statement report; a diff, trace or certificate comparison is not presented",
            PRESENT_EXAMPLE,
        ));
    }
    if from_certificates {
        return statement_from_certificates(ctx, args);
    }
    let period = args.require("--for", "<period>, for example FY2026-P03")?;
    if period.is_empty() || args.flag("--compare").is_some_and(str::is_empty) {
        return Err(usage(
            "statement period codes must not be empty",
            "--for FY2026-P03 [--compare FY2026-P02]",
        ));
    }
    let mode = args.positional[1].as_str();
    if matches!(mode, "diff" | "trace") {
        if args.flag("--known-at").is_some()
            || args.flag("--as-known-at").is_some()
            || crate::issuance::view_flag(args).is_some()
        {
            return Err(usage(
                "statement diff and trace select two frontiers with --before and --after; --known-at, --as-known-at and the restatement views (--as-originally-reported, --as-issued-to, --as-reported-in, --as-currently-stated) do not select this workflow",
                "fa statement diff --definition balance-sheet --for <period> --before <seq> --after <seq> --json",
            ));
        }
        if mode == "diff" && args.flag("--max-publications").is_some() {
            return Err(usage(
                "--max-publications bounds a statement trace, not a two-frontier diff",
                "use statement trace with --max-publications, or omit that flag for statement diff",
            ));
        }
        let def_name = args.require("--definition", "balance-sheet|income-statement")?;
        let definition = StatementDefinition::embedded(def_name).map_err(|error| {
            usage(
                format!("statement definition: {error}"),
                "fa statement diff --definition balance-sheet --for <period> --before <seq> --json",
            )
        })?;
        let before_raw = args.require("--before", "<seq>")?;
        let before = CommitSeq(before_raw.parse::<u64>().map_err(|_| {
            usage(
                "--before must be a recorded CommitSeq integer",
                "--before 1",
            )
        })?);
        let after = match args.flag("--after") {
            None | Some("HEAD") => None,
            Some(raw) => Some(CommitSeq(raw.parse::<u64>().map_err(|_| {
                usage(
                    "--after must be HEAD or a recorded CommitSeq integer",
                    "--after HEAD",
                )
            })?)),
        };
        let compare_raw = args.flag("--compare").map(String::from);
        let who = ctx.principal(args);
        let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
        let capability = ctx.capability(
            args,
            if certify {
                &["read", "produce"]
            } else {
                &["read"]
            },
        )?;
        let mut selection = StatementSelection {
            definition,
            periods: vec![period.to_string()],
            comparative: compare_raw.iter().cloned().collect(),
        };
        let mut book = ctx.books.open_admitted(args, |book| {
            let spec = book
                .read_scope(who, &capability)??
                .genesis_spec_at(after)??;
            let (periods, _) = expand_statement_selector(&spec.calendar, period)?;
            let comparative = match &compare_raw {
                Some(raw) => expand_statement_selector(&spec.calendar, raw)?.0,
                None => Vec::new(),
            };
            selection.periods = periods;
            selection.comparative = comparative;
            prepare_certificate_history(
                book,
                &capability,
                if certify {
                    &[fa_policy::Op::Produce]
                } else {
                    &[]
                },
                Some(before),
            )?;
            let invalid = if let Some(after_seq) = after {
                before > after_seq || book.is_future_recorded_seq(&capability, after_seq)??
            } else {
                let head = book.head(&capability)??;
                before > head
            };
            if invalid {
                return Err(Fail::Refusal(fa_journal::Refusal::new(
                    fa::statements::STATEMENT_INVALID,
                    exit::REFUSAL,
                    "comparison needs before <= after <= observed book head",
                    "plan §8.3 / §12.5 (same statement question at two recorded frontiers)",
                    "pass a --before sequence no later than --after, and neither beyond the book's head; omit --after to compare with the head",
                )));
            }
            Ok(())
        })?;
        let comparison = StatementDiffRequest {
            selection,
            before,
            after,
        };
        if mode == "diff" {
            if certify {
                let certified = if functional {
                    book.certify_functional_statement_diff(who, &capability, &comparison)??
                } else {
                    book.certify_statement_diff(who, &capability, &comparison)??
                };
                return emit_certified_statement_diff(
                    &ctx.out,
                    &ctx.files,
                    args,
                    &mut book,
                    &capability,
                    &certified,
                );
            }
            let diff = if functional {
                book.functional_statement_diff(who, &capability, &comparison)??
            } else {
                book.statement_diff(who, &capability, &comparison)??
            };
            return render_statement_diff(&ctx.out, &book, &diff, None);
        }
        let request = StatementTraceRequest {
            comparison,
            max_publications: max_publications(args)?,
        };
        if certify {
            let certified = if functional {
                book.certify_functional_statement_trace(who, &capability, &request)??
            } else {
                book.certify_statement_trace(who, &capability, &request)??
            };
            return emit_certified_statement_trace(
                &ctx.out,
                &ctx.files,
                args,
                &mut book,
                &capability,
                &certified,
            );
        }
        let trace = if functional {
            book.functional_statement_trace(who, &capability, &request)??
        } else {
            book.statement_trace(who, &capability, &request)??
        };
        return render_statement_trace(&ctx.out, &book, &trace, None);
    }
    let definition = StatementDefinition::embedded(mode).map_err(|error| {
        usage(
            format!("statement definition: {error}"),
            "fa statement balance-sheet|income-statement --for <period> --json; the cash flow statement is fa gl cash-flow --account <cash accounts> --from YYYY-MM-DD --to YYYY-MM-DD --policy <file.json|-> | --policy-name <name>",
        )
    })?;
    let compare_raw = args.flag("--compare").map(String::from);
    let mut selection = StatementSelection {
        definition,
        periods: vec![period.to_string()],
        comparative: compare_raw.iter().cloned().collect(),
    };
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let view = crate::issuance::reported_view(
        args,
        "fa statement balance-sheet --for FY2026-P03 --as-originally-reported | --as-issued-to <audience> | --as-reported-in C:<oid>",
    )?;
    let who = ctx.principal(args);
    let capability = ctx.capability(
        args,
        if certify {
            &["read", "produce"]
        } else {
            &["read"]
        },
    )?;
    let is_scenario_branch = args
        .flag("--branch")
        .is_some_and(|branch| branch != "trunk");
    let mut resolved_coordinate = None;
    let mut admitted_seq = None;
    let mut last_primary_period: Option<String> = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        if certify {
            admit_direct_certification(book, &capability, "certifying and retaining a statement")?;
        }
        let scope = book.read_scope(who, &capability)??;
        let coordinate = if is_scenario_branch {
            None
        } else {
            Some(known_at_read_flag(args, book, out, &capability)?)
        };
        // The calendar is read at the statement's own coordinate: a token
        // pinned to an earlier state may not read the head.
        let spec = scope.genesis_spec_at(coordinate.and_then(|(seq, _)| seq))??;
        let (periods, last_period) = expand_statement_selector(&spec.calendar, period)?;
        let comparative = match &compare_raw {
            Some(raw) => expand_statement_selector(&spec.calendar, raw)?.0,
            None => Vec::new(),
        };
        selection.periods = periods;
        selection.comparative = comparative;
        last_primary_period = last_period;
        // Each resolved column's reach is judged against the scope caveats
        // before the book is stamped or any column/transition is read
        // (doctrine 8, fa-0x0), and again at the pinned coordinate before folding.
        let reach = if functional {
            ReportSelection::FunctionalStatement(Box::new(selection.clone()))
        } else {
            ReportSelection::from(selection.clone())
        };
        if let Some(coordinate) = coordinate {
            let seq = scope.admit_report(&reach, coordinate.0)??;
            resolved_coordinate = Some(coordinate);
            admitted_seq = Some(seq);
        }
        if !functional {
            prepare_native_certificate_history(book, &capability, None)?;
        }
        Ok(())
    })?;
    let reach = if functional {
        ReportSelection::FunctionalStatement(Box::new(selection.clone()))
    } else {
        ReportSelection::from(selection.clone())
    };
    let (mut known_at, requested_utc_ns) = match resolved_coordinate {
        Some(coordinate) => coordinate,
        None => known_at_read_flag(args, &book, &ctx.out, &capability)?,
    };
    if let Some(seq) = admitted_seq {
        ctx.out.at_prefix(&book, seq);
    } else if let Some(seq) = known_at {
        ctx.out.at_prefix(&book, seq);
    } else {
        ctx.out.at_book(&book)?;
    }
    // Plan §7.4: native views retain their coordinate semantics. Functional
    // issued views replay the saved question and inherit omitted comparatives;
    // selecting an old prefix alone cannot establish the issued valuation basis.
    // A multi-period range has its own rule, `reported_range` (`fa-r8zg.35`).
    let reported_period = last_primary_period.as_deref().unwrap_or(period);
    let is_range = selection.periods.len() > 1;
    let mut reported_source = None;
    if let Some(view) = &view {
        book.read_scope(who, &capability)??
            .admit_report(&reach, known_at)??;
        if functional {
            let (at, source) = if is_range {
                reported_range(
                    &book,
                    &capability,
                    view,
                    period,
                    &selection.periods,
                    reported_period,
                )?
            } else {
                crate::issuance::reported_statement_source(
                    &book,
                    &capability,
                    view,
                    reported_period,
                )?
            };
            known_at = Some(at);
            if let Some(source) = source {
                let ReportSelection::FunctionalStatement(saved) = &source.selection else {
                    return Err(crate::issuance::functional_statement_mismatch(
                        "the reported certificate is not a built-in functional statement",
                    ));
                };
                if saved.definition.name() != selection.definition.name()
                    || saved.definition.kind() != selection.definition.kind()
                    || args
                        .flag("--definition")
                        .is_some_and(|name| name != saved.definition.name())
                    || saved.periods != selection.periods
                    || args
                        .flag("--compare")
                        .is_some_and(|_| saved.comparative != selection.comparative)
                {
                    return Err(crate::issuance::functional_statement_mismatch(
                        "the requested definition, primary period or comparative differs from the reported functional statement",
                    ));
                }
                selection = (**saved).clone();
                reported_source = Some(source);
            }
        } else if is_range {
            let (at, _) = reported_range(
                &book,
                &capability,
                view,
                period,
                &selection.periods,
                reported_period,
            )?;
            known_at = Some(at);
        } else {
            known_at = Some(crate::issuance::reported_known_at(
                &book,
                &capability,
                view,
                reported_period,
            )?);
        }
    }
    let reach = if functional {
        ReportSelection::FunctionalStatement(Box::new(selection.clone()))
    } else {
        reach
    };
    book.read_scope(who, &capability)??
        .admit_report(&reach, known_at)??;
    if !functional {
        book.prepare_native_certificate_history(&capability, known_at)?;
    }
    let render_definition = render.as_ref().map(|_| selection.definition.clone());
    let (statement, certificate) = if let Some(source) = reported_source {
        // Retention reuses the issued bytes instead of invoking the fresh
        // certification API, so keep its Produce gate before any rendered
        // document can be written by the shared presentation path.
        if certify {
            fa_policy::require(
                &capability,
                fa_policy::Op::Produce,
                "retaining an issued functional statement certificate",
            )
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        let bytes = source
            .canonical_bytes()
            .map_err(|error| Fail::Internal(format!("reported functional statement: {error}")))?;
        book.replay_report_artifact_for_with_history(
            who,
            &capability,
            &bytes,
            Some(&source.digest),
            fa::ReportArtifactExpectation::AsSupplied,
        )??;
        let fa::ReportOutput::FunctionalStatement(statement) =
            book.replay_report(&capability, &source)??
        else {
            return Err(Fail::Internal(
                "reported functional statement returned another family".into(),
            ));
        };
        ctx.out.time_selection(source.time_selection.as_ref());
        (*statement, certify.then_some(source))
    } else if functional && certify {
        let certified = match requested_utc_ns {
            Some(instant) => {
                book.certify_functional_statement_at_instant(who, &capability, selection, instant)??
            }
            None => book.certify_functional_statement(who, &capability, selection, known_at)??,
        };
        ctx.out
            .time_selection(certified.certificate.time_selection.as_ref());
        (certified.statement, Some(certified.certificate))
    } else if functional {
        (
            book.functional_statement(who, &capability, selection, known_at)??,
            None,
        )
    } else if certify {
        let certified = match requested_utc_ns {
            Some(instant) => {
                book.certify_statement_at_instant(&capability, selection, instant)??
            }
            None => book.certify_statement(&capability, selection, known_at)??,
        };
        ctx.out
            .time_selection(certified.certificate.time_selection.as_ref());
        (certified.statement, Some(certified.certificate))
    } else {
        (book.statement(&capability, selection, known_at)??, None)
    };
    // Render every amount, column and mapping before retaining a certificate
    // or emitting a success. Missing units never become printable fallbacks.
    let render_units = crate::cli::units_at_known_at(&book, CommitSeq(statement.known_at));
    let rendered = with_incomplete_periods(
        statement_presentation_basis(&statement, &render_units, functional)?,
        &book.read_scope(who, &capability)??,
        &statement,
    )?;
    let presented = presentation
        .map(|request| present_statement(&statement, &render_units, request))
        .transpose()?;
    // A requested document is rendered (a missing clock tick refused) and
    // written before a certificate is retained or the report emitted.
    let rendering = match (render.as_ref(), render_definition.as_ref()) {
        (Some(request), Some(definition)) => {
            let specs = unit_format_specs(
                &render_units,
                statement.lines.iter().map(|line| line.unit_id),
            )?;
            let mut ir = fa::render_statement_ir(&statement, definition, &specs)
                .map_err(|e| statement_render_fail("statement IR", e))?;
            if let Some(presented) = &presented {
                ir = ir
                    .with_presentation(&presented.units)
                    .map_err(|e| statement_render_fail("presented statement IR", e))?;
            }
            if functional {
                let left_out = statement
                    .excluded_quantity_units
                    .iter()
                    .flatten()
                    .map(|quantity| {
                        render_units
                            .lookup(&quantity.unit)
                            .map(|unit| unit.0)
                            .ok_or_else(|| {
                                Fail::Internal(format!("unit {} is not registered", quantity.unit))
                            })
                    })
                    .collect::<Result<std::collections::BTreeSet<_>, _>>()?;
                ir = ir
                    .with_left_out_quantities(
                        &statement,
                        &unit_format_specs(&render_units, left_out)?,
                    )
                    .map_err(|e| statement_render_fail("left-out quantities", e))?;
                let unit = functional_statement_unit(&statement, &render_units)?;
                ir.definition_name
                    .push_str(&format!(" (functional {unit}; retained base amounts)"));
                ir.markdown.push_str(&format!("\nValuation basis: functional currency {unit}, from retained base amounts verified under their original laws.\n"));
            }
            let rendering = render_ir(&book, &ctx.files, &capability, request, &ir)?;
            write_rendering(&ctx.files, request, &rendering)?;
            Some(rendering)
        }
        _ => None,
    };
    let retained = certificate
        .as_ref()
        .map(|certificate| {
            notary::retain_report_certificate(&mut book, &ctx.files, args, certificate, &capability)
        })
        .transpose()?;
    let digest = certificate
        .as_ref()
        .map(|certificate| hex(&certificate.digest));
    emit_statement(&ctx.out, &statement, rendered, digest.as_deref());
    if let Some(presented) = presented {
        let (fields, human) = presented.display;
        ctx.out.event("statement_presented", fields, &human);
    }
    if let (Some(certificate), Some((bytes, retained))) = (certificate.as_ref(), retained) {
        notary::emit_report_certificate(&ctx.out, args, certificate, &bytes, &retained);
    }
    if let (Some(request), Some(rendering)) = (render.as_ref(), rendering) {
        emit_rendering(&ctx.out, request, rendering);
    }
    Ok(())
}

const STATEMENT_CERTIFICATES_EXAMPLE: &str = "fa statement diff --before-certificate C:<oid> --after-certificate C:<oid> [--certify] --json, or fa statement trace --from-diff C:<oid> [--max-publications 64] --certify --json";

/// `--max-publications` for a statement trace (default 64); the library
/// refuses a value outside 1..=256.
pub(crate) fn max_publications(args: &Args) -> Result<usize, Fail> {
    args.flag("--max-publications")
        .unwrap_or("64")
        .parse()
        .map_err(|_| {
            usage(
                "--max-publications must be an integer in 1..=256",
                "--max-publications 64",
            )
        })
}

/// Retain a certified statement comparison (after its replay), then render
/// the bridge and its certificate.
pub(crate) fn emit_certified_statement_diff(
    out: &Out,
    files: &Files,
    args: &Args,
    book: &mut Book,
    capability: &Capability,
    certified: &fa::CertifiedStatementDiff,
) -> Result<(), Fail> {
    let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
    let (bytes, retained) =
        notary::retain_report_artifact(book, files, args, &artifact, capability)?;
    render_statement_diff(out, book, &certified.report, Some(&hex(artifact.digest())))?;
    notary::emit_report_artifact(
        out,
        args,
        &artifact,
        certified.certificate.output_format(),
        &bytes,
        &retained,
    );
    Ok(())
}

/// Retain a certified statement trace (after its replay), then render the
/// publications and the trace certificate.
pub(crate) fn emit_certified_statement_trace(
    out: &Out,
    files: &Files,
    args: &Args,
    book: &mut Book,
    capability: &Capability,
    certified: &fa::CertifiedStatementTrace,
) -> Result<(), Fail> {
    let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
    let (bytes, retained) =
        notary::retain_report_artifact(book, files, args, &artifact, capability)?;
    render_statement_trace(out, book, &certified.report, Some(&hex(artifact.digest())))?;
    notary::emit_report_artifact(
        out,
        args,
        &artifact,
        std::str::from_utf8(certified.certificate.output_format())
            .map_err(|error| Fail::Internal(format!("statement trace format: {error}")))?,
        &bytes,
        &retained,
    );
    Ok(())
}

/// The statement a caller says it means (`--for`, `--compare`,
/// `--definition`) must be exactly the one the retained certificates answer.
/// It is checked, never used to re-select; omitting it accepts theirs.
fn statement_question_matches(args: &Args, selection: &fa::ReportSelection) -> Result<(), Fail> {
    let selection = selection.statement_metadata()
        .map_err(|error| Fail::Internal(format!("statement selection metadata: {error}")))?
        .ok_or_else(|| Fail::Refusal(fa_journal::Refusal::new(
            fa::certificate::code::CERTIFICATE_INVALID,
            exit::VERIFICATION,
            "the source certificate does not select a financial statement",
            "plan §8.3 / §13.6 (a statement comparison preserves its source family)",
            "pass two retained native or functional statement certificates of the same definition",
        )))?;
    let definition = selection.definition_name;
    let comparative: Vec<String> = args
        .flag("--compare")
        .into_iter()
        .map(String::from)
        .collect();
    let same_definition = args
        .flag("--definition")
        .is_none_or(|name| name == definition);
    let same_periods = args.flag("--for").is_none_or(|period| {
        selection.periods == [period] && selection.comparative == comparative.as_slice()
    });
    if same_definition && same_periods {
        return Ok(());
    }
    let compared = if selection.comparative.is_empty() {
        "no comparative".to_string()
    } else {
        format!("comparative {}", selection.comparative.join(", "))
    };
    Err(fa_journal::Refusal::new(
        fa::certificate::code::CERTIFICATE_INVALID,
        exit::VERIFICATION,
        format!(
            "the certificates answer {definition} for {} with {compared}, not the statement --for/--compare/--definition name",
            selection.periods.join(", ")
        ),
        "plan §8.3 / §13.6 (a retained comparison answers only the question its sources were certified for)",
        "pass the certificates of the statement you mean, or omit --for, --compare and --definition to accept theirs",
    )
    .into())
}

/// `statement diff --before-certificate --after-certificate` bridges two
/// retained statement certificates; `statement trace --from-diff` attributes a
/// saved comparison to every intermediate publication. Both replay what was
/// retained and keep the original source certificates. Frontiers are never
/// re-selected; a stated --for/--compare/--definition is checked against them.
fn statement_from_certificates(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    for flag in [
        "--before",
        "--after",
        "--known-at",
        "--as-known-at",
        "--branch",
    ] {
        if args.flag(flag).is_some() {
            return Err(usage(
                format!(
                    "{flag} selects a frontier; certificate inputs already fix both frontiers on trunk"
                ),
                STATEMENT_CERTIFICATES_EXAMPLE,
            ));
        }
    }
    if let Some(flag) = crate::issuance::view_flag(args) {
        return Err(usage(
            format!(
                "{flag} selects a frontier; certificate inputs already fix both frontiers on trunk"
            ),
            STATEMENT_CERTIFICATES_EXAMPLE,
        ));
    }
    if args.flag("--compare").is_some() && args.flag("--for").is_none() {
        return Err(usage(
            "--compare names the comparative column of a --for period",
            "--for FY2026-P03 --compare FY2026-P02, or omit both to accept the certificates' own periods",
        ));
    }
    // The statement verb also serves date-, unit-, role- and regulatory-
    // selected families. None may silently reinterpret a saved question.
    // Check registered statement options only; global authority and output
    // controls remain available. Frontier-specific errors above stay precise.
    let registry = crate::verbs::registry().map_err(|error| Fail::Internal(error.into()))?;
    let verb = registry
        .verbs
        .iter()
        .find(|verb| verb.name == "statement")
        .ok_or_else(|| Fail::Internal("statement verb is missing".into()))?;
    const SAVED_FLAGS: &[&str] = &[
        "--before-certificate",
        "--after-certificate",
        "--from-diff",
        "--for",
        "--compare",
        "--definition",
        "--max-publications",
        "--certificate-out",
        "--expect",
        "--request-out",
        "--grant",
    ];
    for flag in &verb.flags {
        if args.flag(flag).is_some() && !SAVED_FLAGS.contains(&flag.as_str()) {
            return Err(usage(
                format!("{flag} does not apply to a statement selected by saved certificates"),
                STATEMENT_CERTIFICATES_EXAMPLE,
            ));
        }
    }
    for switch in &verb.switches {
        if args.switch(switch) && !["--certify", "--functional"].contains(&switch.as_str()) {
            return Err(usage(
                format!("{switch} does not apply to a statement selected by saved certificates"),
                STATEMENT_CERTIFICATES_EXAMPLE,
            ));
        }
    }
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let who = ctx.principal(args);
    match args.positional[1].as_str() {
        "diff" => {
            if args.flag("--from-diff").is_some() || args.flag("--max-publications").is_some() {
                return Err(usage(
                    "--from-diff and --max-publications start a statement trace, not a statement diff",
                    "fa statement trace --from-diff C:<oid> --certify --json",
                ));
            }
            let (Some(before), Some(after)) = (
                args.flag("--before-certificate"),
                args.flag("--after-certificate"),
            ) else {
                return Err(usage(
                    "a certificate comparison needs both --before-certificate and --after-certificate",
                    STATEMENT_CERTIFICATES_EXAMPLE,
                ));
            };
            if before == "-" && after == "-" {
                return Err(usage(
                    "only one certificate can arrive on stdin",
                    "pass the other certificate as its C:<oid> or its saved file",
                ));
            }
            let capability = ctx.capability(
                args,
                if certify {
                    &["read", "produce"]
                } else {
                    &["read"]
                },
            )?;
            // Admission precedes fetching retained bytes or reading a file.
            let mut book = ctx.books.open_admitted(args, |book| {
                prepare_certificate_history(
                    book,
                    &capability,
                    if certify {
                        &[fa_policy::Op::Produce]
                    } else {
                        &[]
                    },
                    None,
                )
            })?;
            let decode = fa::ReportArtifact::decode;
            let before = notary::certificate_input(
                &book,
                &ctx.files,
                "--before-certificate",
                before,
                who,
                &capability,
                decode,
            )?;
            let after = notary::certificate_input(
                &book,
                &ctx.files,
                "--after-certificate",
                after,
                who,
                &capability,
                decode,
            )?;
            if let (Some(before), Some(after)) = (
                before.equity_roll_forward_certificate(),
                after.equity_roll_forward_certificate(),
            ) {
                return statement_equity_diff_from_certificates(
                    &ctx.out,
                    &ctx.files,
                    args,
                    &mut book,
                    who,
                    &capability,
                    before,
                    after,
                    certify,
                );
            }
            if before.family() != fa::ReportArtifactFamily::Native
                || after.family() != fa::ReportArtifactFamily::Native
            {
                return Err(fa_journal::Refusal::new(
                    fa::certificate::code::CERTIFICATE_INVALID,
                    exit::VERIFICATION,
                    format!(
                        "statement comparison cannot combine {} and {} certificates",
                        before.family().name(),
                        after.family().name(),
                    ),
                    "plan §8.3 / §12.1 (both sources must answer the same typed statement question)",
                    "pass two native/functional statement certificates, or two v2 equity-roll-forward certificates with the independently retained equity-roll-forward-diff --expect request",
                ).into());
            }
            if let Some(flag) = ["--expect", "--request-out"]
                .into_iter()
                .find(|flag| args.flag(flag).is_some())
            {
                return Err(usage(
                    format!("{flag} applies only to saved equity-roll-forward comparisons"),
                    "omit --expect and --request-out for built-in or custom statement comparisons",
                ));
            }
            let (before, after) = (before.source_certificate(), after.source_certificate());
            // Mismatched sources are the library's refusal; this checks only
            // the question the caller stated against the first source.
            statement_question_matches(args, &before.selection)?;
            if args.switch("--functional") && !before.selection.uses_functional_valuations() {
                return Err(fa_journal::Refusal::new(
                    fa::certificate::code::CERTIFICATE_INVALID,
                    exit::VERIFICATION,
                    "--functional requires two functional statement source certificates",
                    "plan §8.3 / §12.5 (a comparison preserves its sources' accounting basis)",
                    "pass two retained functional statement certificates, or omit --functional to compare two native statement certificates",
                ).into());
            }
            // Functional sources also need immutable Entry creation history
            // when their prefix is HEAD after reopening a checkpointed book.
            for source in [before, after] {
                if source.selection.uses_functional_valuations() {
                    let bytes = source.canonical_bytes().map_err(|error| {
                        Fail::Internal(format!("functional comparison source: {error}"))
                    })?;
                    book.replay_report_artifact_for_with_history(
                        who,
                        &capability,
                        &bytes,
                        Some(&source.digest),
                        fa::ReportArtifactExpectation::AsSupplied,
                    )??;
                }
            }
            // Both sources replay: load the earlier retained prefix.
            book.prepare_report_history(
                who,
                &capability,
                Some(before.known_at.min(after.known_at)),
            )??;
            if certify {
                let certified =
                    book.compare_statement_certificates(who, &capability, before, after)??;
                return emit_certified_statement_diff(
                    &ctx.out,
                    &ctx.files,
                    args,
                    &mut book,
                    &capability,
                    &certified,
                );
            }
            let diff = book.diff_statement_certificates(who, &capability, before, after)??;
            render_statement_diff(&ctx.out, &book, &diff, None)
        }
        "trace" => {
            if args.flag("--before-certificate").is_some()
                || args.flag("--after-certificate").is_some()
            {
                return Err(usage(
                    "a statement trace starts from one saved comparison: --from-diff, not --before-certificate or --after-certificate",
                    "fa statement diff --before-certificate C:<oid> --after-certificate C:<oid> --certify --json, then fa statement trace --from-diff <its C:oid> --certify --json",
                ));
            }
            let Some(comparison) = args.flag("--from-diff") else {
                return Err(usage(
                    "a statement trace from certificates needs --from-diff",
                    STATEMENT_CERTIFICATES_EXAMPLE,
                ));
            };
            if !certify {
                return Err(usage(
                    "statement trace --from-diff certifies every intermediate publication of the saved comparison; add --certify",
                    "fa statement trace --from-diff C:<oid> --certify --json",
                ));
            }
            let capability = ctx.capability(args, &["read", "produce"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                prepare_certificate_history(book, &capability, &[fa_policy::Op::Produce], None)
            })?;
            let limit = max_publications(args)?;
            let comparison = notary::certificate_input(
                &book,
                &ctx.files,
                "--from-diff",
                comparison,
                who,
                &capability,
                fa::StatementDiffCertificate::decode,
            )?;
            statement_question_matches(args, &comparison.report_selection()?)?;
            if args.switch("--functional") && !comparison.uses_functional_valuations() {
                return Err(fa_journal::Refusal::new(
                    fa::certificate::code::CERTIFICATE_INVALID,
                    exit::VERIFICATION,
                    "--functional requires a retained functional statement comparison",
                    "plan §8.3 / §12.5 (a trace preserves its sources' accounting basis)",
                    "pass a functional statement diff, or omit --functional to trace a native comparison",
                ).into());
            }
            // The trace replays every publication from the earlier source on.
            let (before, after) = comparison.sources();
            book.prepare_report_history(
                who,
                &capability,
                Some(before.known_at.min(after.known_at)),
            )??;
            let certified = if comparison.uses_functional_valuations() {
                book.certify_functional_statement_trace_from_diff(
                    who,
                    &capability,
                    &comparison,
                    limit,
                )??
            } else {
                book.certify_statement_trace_from_diff(who, &capability, &comparison, limit)??
            };
            emit_certified_statement_trace(
                &ctx.out,
                &ctx.files,
                args,
                &mut book,
                &capability,
                &certified,
            )
        }
        other => Err(usage(
            format!(
                "certificate inputs select statement diff or statement trace, not statement {other}"
            ),
            STATEMENT_CERTIFICATES_EXAMPLE,
        )),
    }
}

fn statement_columns_json(statement: &Statement) -> Vec<Json> {
    statement
        .columns
        .iter()
        .map(|column| {
            let mode = if column.effective_from.is_some() {
                "activity"
            } else {
                "stock"
            };
            obj(vec![
                ("label", s(&column.label)),
                ("periods", Json::Arr(column.periods.iter().map(s).collect())),
                ("mode", s(mode)),
                (
                    "effective_from",
                    column
                        .effective_from
                        .map_or(Json::Null, |day| s(day.render())),
                ),
                ("effective_through", s(column.effective_through.render())),
            ])
        })
        .collect()
}

fn statement_line_changes_json(
    changes: &[fa::StatementLineChange],
    units: &fa_money::UnitRegistry,
) -> Result<Vec<Json>, Fail> {
    changes
        .iter()
        .map(|line| {
            let unit = fa_money::UnitId(line.unit_id);
            let code = registered_unit_code(unit, units)?;
            let fmt_vec = |vals: &[i128]| -> Result<Json, Fail> {
                Ok(Json::Arr(
                    vals.iter()
                        .map(|m| Ok(s(render_amount(Amount::new(unit, *m), units)?)))
                        .collect::<Result<Vec<_>, Fail>>()?,
                ))
            };
            Ok(obj(vec![
                ("code", s(&line.code)),
                ("label", s(&line.label)),
                ("unit", s(code)),
                ("before", fmt_vec(&line.before)?),
                ("after", fmt_vec(&line.after)?),
                ("delta", fmt_vec(&line.delta)?),
            ]))
        })
        .collect()
}

fn statement_mapping_json(mapping: &fa::AccountMapping) -> Result<Json, Fail> {
    let account_type = AccountType(mapping.account.account_type)
        .name()
        .ok_or_else(|| {
            Fail::Internal(format!(
                "statement mapping {} has an unregistered account type",
                mapping.account.code
            ))
        })?;
    Ok(obj(vec![
        ("account_vid", s(format!("{:032x}", mapping.account.id))),
        ("account", s(&mapping.account.code)),
        ("name", s(&mapping.account.name)),
        ("type", s(account_type)),
        ("line", s(&mapping.line_code)),
    ]))
}

fn statement_mapping_changes_json(
    changes: &[fa::StatementMappingChange],
) -> Result<Vec<Json>, Fail> {
    changes
        .iter()
        .map(|c| {
            Ok(obj(vec![
                ("account_vid", s(format!("{:032x}", c.account_id))),
                (
                    "before",
                    match &c.before {
                        Some(m) => statement_mapping_json(m)?,
                        None => Json::Null,
                    },
                ),
                (
                    "after",
                    match &c.after {
                        Some(m) => statement_mapping_json(m)?,
                        None => Json::Null,
                    },
                ),
            ]))
        })
        .collect()
}

/// One text line for each changed amount and each changed account placement.
/// Lines that did not move are only in the JSON.
fn statement_diff_text(
    diff: &fa::StatementDiff,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<String>, Fail> {
    let mut text = Vec::new();
    for line in diff.lines() {
        let unit = fa_money::UnitId(line.unit_id);
        let money = |mantissa| render_amount(Amount::new(unit, mantissa), units);
        let amounts = line.before.iter().zip(&line.after).zip(&line.delta);
        for (column, ((before, after), delta)) in diff.after().columns.iter().zip(amounts) {
            if *delta != 0 {
                text.push(format!(
                    "  {} to {}  {} {}: {} -> {} (change {})",
                    column.label,
                    column.effective_through.render(),
                    line.code,
                    line.label,
                    money(*before)?,
                    money(*after)?,
                    money(*delta)?,
                ));
            }
        }
    }
    for change in diff.mapping_changes() {
        let placed = |mapping: &fa::AccountMapping, how: String| {
            format!(
                "  account {} {}: {how}",
                mapping.account.code, mapping.account.name
            )
        };
        text.extend(match (&change.before, &change.after) {
            (Some(before), Some(after)) if before.line_code != after.line_code => Some(placed(
                after,
                format!(
                    "moved from line {} to {}",
                    before.line_code, after.line_code
                ),
            )),
            (Some(_), Some(after)) => Some(placed(
                after,
                format!("changed in the chart, still on line {}", after.line_code),
            )),
            (None, Some(after)) => Some(placed(after, format!("new on line {}", after.line_code))),
            (Some(before), None) => Some(placed(
                before,
                format!("no longer on line {}", before.line_code),
            )),
            (None, None) => None,
        });
    }
    Ok(text)
}

pub(crate) fn render_statement_diff(
    out: &Out,
    book: &Book,
    diff: &fa::StatementDiff,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let before = diff.before();
    let after = diff.after();
    let units = units_at_known_at(book, CommitSeq(after.known_at));
    let units = units.as_ref();
    let periods: Vec<String> = after
        .columns
        .iter()
        .flat_map(|column| column.periods.iter().cloned())
        .collect();
    out.known_at(CommitSeq(after.known_at));
    out.effective(periods_selector(&periods));
    let columns = statement_columns_json(after);
    let lines = statement_line_changes_json(diff.lines(), units)?;
    let mapping_changes = statement_mapping_changes_json(diff.mapping_changes())?;
    let mut fields = vec![
        ("name", s(&after.definition_name)),
        (
            "definition_version",
            Json::Int(i128::from(after.definition_version)),
        ),
        ("definition_digest", s(hex(&after.definition_digest))),
        ("before_known_at", Json::Int(i128::from(before.known_at))),
        ("after_known_at", Json::Int(i128::from(after.known_at))),
        ("amounts_changed", Json::Bool(diff.amounts_changed())),
        ("unchanged", Json::Bool(diff.is_unchanged())),
        ("columns", Json::Arr(columns)),
        ("lines", Json::Arr(lines)),
        ("mapping_changes", Json::Arr(mapping_changes)),
    ];
    let changes = statement_diff_text(diff, units)?;
    let mut human = format!(
        "{} diff · {} -> {} · {}",
        after.definition_name,
        before.known_at,
        after.known_at,
        if changes.is_empty() {
            "nothing changed"
        } else {
            "changed"
        }
    );
    // The event declares all three fields (nullable), so a native diff
    // carries them too, as the statement event does.
    if let Some(base_unit) = diff.functional_unit() {
        let code = registered_unit_code(base_unit, units)?;
        fields.extend([
            ("functional", Json::Bool(true)),
            ("base_unit", s(&code)),
            ("valuation_basis", s("retained-base-amounts")),
        ]);
        human.push_str(&format!(" · functional {code} · retained base amounts"));
    } else {
        fields.extend([
            ("functional", Json::Bool(false)),
            ("base_unit", Json::Null),
            ("valuation_basis", s("native-amounts")),
        ]);
    }
    for change in changes {
        human.push('\n');
        human.push_str(&change);
    }
    out.event_with_certificate("statement_diff", fields, &human, certificate);
    Ok(())
}

pub(crate) fn render_statement_trace(
    out: &Out,
    book: &Book,
    trace: &fa::StatementTrace,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let summary = trace.summary();
    let before = summary.before();
    let after = summary.after();
    let units = units_at_known_at(book, CommitSeq(after.known_at));
    let units = units.as_ref();
    let periods: Vec<String> = after
        .columns
        .iter()
        .flat_map(|column| column.periods.iter().cloned())
        .collect();
    out.known_at(CommitSeq(after.known_at));
    out.effective(periods_selector(&periods));
    let columns = statement_columns_json(after);
    let lines = statement_line_changes_json(summary.lines(), units)?;
    let mapping_changes = statement_mapping_changes_json(summary.mapping_changes())?;
    let publications = trace
        .publications()
        .iter()
        .map(|pub_step| {
            let entries: Vec<Json> = pub_step
                .entries
                .iter()
                .map(|link| {
                    let event_name = match link.event {
                        StatementEntryEvent::Recorded => "recorded",
                        StatementEntryEvent::BecameVisible => "became_visible",
                    };
                    obj(vec![
                        ("event", s(event_name)),
                        ("vid", s(format!("{:032x}", link.entry_ref.vid.0))),
                        ("entry_digest", s(hex(&link.entry_ref.entry_digest))),
                        ("class", s(link.class.name().unwrap_or("?"))),
                        ("recorded_at", Json::Int(i128::from(link.recorded_at.0))),
                        (
                            "posting_date",
                            link.posting_date.map_or(Json::Null, |d| s(d.render())),
                        ),
                        ("principal", s(format!("{:032x}", link.principal.0))),
                        (
                            "references",
                            Json::Arr(
                                link.references
                                    .iter()
                                    .map(|r| s(format!("{:032x}", r.vid.0)))
                                    .collect(),
                            ),
                        ),
                        (
                            "migration_run",
                            link.migration_run
                                .map_or(Json::Null, |v| s(format!("{:032x}", v.0))),
                        ),
                    ])
                })
                .collect();
            Ok(obj(vec![
                ("recorded_at", Json::Int(i128::from(pub_step.recorded_at.0))),
                ("unchanged", Json::Bool(pub_step.is_unchanged())),
                ("entries", Json::Arr(entries)),
                (
                    "changes",
                    Json::Arr(statement_line_changes_json(&pub_step.changes, units)?),
                ),
                (
                    "mapping_changes",
                    Json::Arr(statement_mapping_changes_json(&pub_step.mapping_changes)?),
                ),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let mut fields = vec![
        ("name", s(&after.definition_name)),
        (
            "definition_version",
            Json::Int(i128::from(after.definition_version)),
        ),
        ("definition_digest", s(hex(&after.definition_digest))),
        ("before_known_at", Json::Int(i128::from(before.known_at))),
        ("after_known_at", Json::Int(i128::from(after.known_at))),
        ("had_changes", Json::Bool(trace.had_changes())),
        (
            "publication_count",
            Json::Int(trace.publications().len() as i128),
        ),
        ("columns", Json::Arr(columns)),
        ("lines", Json::Arr(lines)),
        ("mapping_changes", Json::Arr(mapping_changes)),
        ("publications", Json::Arr(publications)),
    ];
    let mut human = format!(
        "{} trace · {} -> {} · {} publication(s) · had_changes={}",
        after.definition_name,
        before.known_at,
        after.known_at,
        trace.publications().len(),
        trace.had_changes()
    );
    if let Some(base_unit) = summary.functional_unit() {
        let code = registered_unit_code(base_unit, units)?;
        fields.extend([
            ("functional", Json::Bool(true)),
            ("base_unit", s(&code)),
            ("valuation_basis", s("retained-base-amounts")),
        ]);
        human.push_str(&format!(" · functional {code} · retained base amounts"));
    } else {
        fields.extend([
            ("functional", Json::Bool(false)),
            ("base_unit", Json::Null),
            ("valuation_basis", s("native-amounts")),
        ]);
    }
    out.event_with_certificate("statement_trace", fields, &human, certificate);
    Ok(())
}

pub(crate) type StatementPresentation = (Vec<(&'static str, Json)>, String);

pub(crate) fn statement_presentation(
    statement: &Statement,
    units: &fa_money::UnitRegistry,
) -> Result<StatementPresentation, Fail> {
    statement_presentation_basis(statement, units, false)
}

fn functional_statement_unit(
    statement: &Statement,
    units: &fa_money::UnitRegistry,
) -> Result<String, Fail> {
    let unit = statement
        .lines
        .first()
        .map(|line| line.unit_id)
        .ok_or_else(|| Fail::Internal("a functional statement has no unit".into()))?;
    if statement.lines.iter().any(|line| line.unit_id != unit) {
        return Err(Fail::Internal(
            "a functional statement contains more than one unit".into(),
        ));
    }
    registered_unit_code(fa_money::UnitId(unit), units)
}

/// Null while every column is one period; [`with_incomplete_periods`] fills it
/// in for a range.
const INCOMPLETE_PERIODS: &str = "incomplete_periods";

/// The quantities (hours, shares) that a report in the book's currency leaves
/// out because they have no value in it (`fa-r8zg.32`).
pub(crate) const EXCLUDED_QUANTITY_UNITS: &str = "excluded_quantity_units";

/// One left-out unit: the statement column, if the report has columns, the
/// unit code and its number of legs.
pub(crate) type ExcludedQuantity<'a> = (Option<&'a str>, &'a str, u64);

pub(crate) fn excluded_quantities_json(quantities: &[ExcludedQuantity<'_>]) -> Json {
    Json::Arr(
        quantities
            .iter()
            .map(|(column, unit, legs)| {
                obj(vec![
                    ("column", column.map_or(Json::Null, s)),
                    ("unit", s(*unit)),
                    ("legs", Json::Int(i128::from(*legs))),
                ])
            })
            .collect(),
    )
}

/// The sentence a reader needs beside the amounts; `None` when nothing was
/// left out.
pub(crate) fn excluded_quantities_note(
    quantities: &[ExcludedQuantity<'_>],
    base: &str,
) -> Option<String> {
    if quantities.is_empty() {
        return None;
    }
    let units: Vec<_> = quantities
        .iter()
        .map(|(column, unit, legs)| {
            let column = column.map_or(String::new(), |column| format!(" in {column}"));
            let legs = match legs {
                1 => "1 leg".to_string(),
                legs => format!("{legs} legs"),
            };
            format!("{unit}{column} ({legs})")
        })
        .collect();
    Some(format!(
        "Not included, because quantities have no value in {base}: {}. The same report without --functional shows them.",
        units.join(", ")
    ))
}

pub(crate) fn statement_presentation_basis(
    statement: &Statement,
    units: &fa_money::UnitRegistry,
    functional: bool,
) -> Result<StatementPresentation, Fail> {
    if statement.columns.is_empty() {
        return Err(Fail::Internal("a statement has no columns".into()));
    }
    let mut human = format!(
        "{} · definition version {} · known at {}\n",
        statement.definition_name, statement.definition_version, statement.known_at,
    );
    let is_activity = statement
        .columns
        .first()
        .is_some_and(|column| column.effective_from.is_some());
    let mut adjustment_periods: Vec<String> = Vec::new();
    let columns = statement
        .columns
        .iter()
        .map(|column| {
            let mode = if column.effective_from.is_some() {
                "activity"
            } else {
                "stock"
            };
            for p in &column.periods {
                if p.contains("-A") && !adjustment_periods.contains(p) {
                    adjustment_periods.push(p.clone());
                }
            }
            human.push_str(&format!(
                "{}: {} · {mode}{} through {}\n",
                column.label,
                column.periods.join(", "),
                column
                    .effective_from
                    .map_or(String::new(), |day| format!(" from {}", day.render())),
                column.effective_through.render(),
            ));
            obj(vec![
                ("label", s(&column.label)),
                ("periods", Json::Arr(column.periods.iter().map(s).collect())),
                ("mode", s(mode)),
                (
                    "effective_from",
                    column
                        .effective_from
                        .map_or(Json::Null, |day| s(day.render())),
                ),
                ("effective_through", s(column.effective_through.render())),
            ])
        })
        .collect();
    if is_activity {
        human.push_str("Closing rule: Closing entries are excluded from flow activity.\n");
    } else {
        human
            .push_str("Closing rule: Closing entries are included in period-end stock balances.\n");
    }
    if !adjustment_periods.is_empty() {
        human.push_str(&format!(
            "Adjustment periods included: {}\n",
            adjustment_periods.join(", ")
        ));
    }
    human.push_str(&format!("{:<34}", "line"));
    for column in &statement.columns {
        let header = match column.effective_from {
            Some(from) => format!(
                "{} ({}..{})",
                column.label,
                from.render(),
                column.effective_through.render()
            ),
            None => format!("{} ({})", column.label, column.effective_through.render()),
        };
        human.push_str(&format!(" {header:>24}"));
    }
    human.push('\n');

    // `fa-r8zg.35` item 7: show only units with activity/balances in range
    // (dropping registered units that are all-zero across every line and
    // column). Keep the base unit (id 0, or the first present unit) when the
    // statement is completely empty so an empty book still renders its lines.
    // Certificates continue pinning the complete underlying `Statement` bytes.
    let mut all_unit_ids: BTreeSet<u32> = BTreeSet::new();
    let mut used_unit_ids: BTreeSet<u32> = BTreeSet::new();
    for line in &statement.lines {
        all_unit_ids.insert(line.unit_id);
        if line.amounts.iter().any(|mantissa| *mantissa != 0) {
            used_unit_ids.insert(line.unit_id);
        }
    }
    if used_unit_ids.is_empty() {
        if all_unit_ids.contains(&0) {
            used_unit_ids.insert(0);
        } else if let Some(&first) = all_unit_ids.iter().next() {
            used_unit_ids.insert(first);
        }
    }
    let omitted_zero_units = all_unit_ids.len().saturating_sub(used_unit_ids.len());

    let units_shown = used_unit_ids
        .iter()
        .map(|id| registered_unit_code(fa_money::UnitId(*id), units).map(s))
        .collect::<Result<Vec<_>, Fail>>()?;
    let units_omitted = i128::try_from(omitted_zero_units).unwrap_or(i128::MAX);

    let mut lines = Vec::with_capacity(statement.lines.len());
    for line in &statement.lines {
        if line.amounts.len() != statement.columns.len() {
            return Err(Fail::Internal(format!(
                "statement line {} has {} amounts for {} columns",
                line.code,
                line.amounts.len(),
                statement.columns.len(),
            )));
        }
        let unit = fa_money::UnitId(line.unit_id);
        let code = registered_unit_code(unit, units)?;
        if !used_unit_ids.contains(&line.unit_id) {
            continue;
        }
        let amounts = line
            .amounts
            .iter()
            .map(|mantissa| render_amount(Amount::new(unit, *mantissa), units))
            .collect::<Result<Vec<_>, Fail>>()?;
        human.push_str(&format!("{:<34}", line.label));
        for amount in &amounts {
            human.push_str(&format!(" {amount:>24}"));
        }
        human.push('\n');
        lines.push(obj(vec![
            ("code", s(&line.code)),
            ("label", s(&line.label)),
            ("unit", s(code)),
            ("amounts", Json::Arr(amounts.iter().map(s).collect())),
        ]));
    }
    if omitted_zero_units > 0 {
        human.push_str(&format!(
            "Omitted {omitted_zero_units} registered unit(s) with zero activity in range.\n"
        ));
    }
    let mappings = statement
        .mappings
        .iter()
        .map(|mapping| {
            let account_type = AccountType(mapping.account.account_type)
                .name()
                .ok_or_else(|| {
                    Fail::Internal(format!(
                        "statement mapping {} has an unregistered account type",
                        mapping.account.code
                    ))
                })?;
            Ok(obj(vec![
                ("account_vid", s(format!("{:032x}", mapping.account.id))),
                ("account", s(&mapping.account.code)),
                ("name", s(&mapping.account.name)),
                ("type", s(account_type)),
                ("line", s(&mapping.line_code)),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let mut fields = vec![
        ("name", s(&statement.definition_name)),
        (
            "definition_version",
            Json::Int(i128::from(statement.definition_version)),
        ),
        ("definition_digest", s(hex(&statement.definition_digest))),
        ("known_at", Json::Int(i128::from(statement.known_at))),
        ("columns", Json::Arr(columns)),
        ("lines", Json::Arr(lines)),
        ("units_shown", Json::Arr(units_shown)),
        ("units_omitted", Json::Int(units_omitted)),
        (INCOMPLETE_PERIODS, Json::Null),
        ("mappings", Json::Arr(mappings)),
        (
            "scope",
            s(if functional {
                "single-book-functional-currency"
            } else {
                "single-book-native-units"
            }),
        ),
    ];
    if functional {
        let unit = functional_statement_unit(statement, units)?;
        fields.extend([
            ("functional", Json::Bool(true)),
            ("base_unit", s(&unit)),
            ("valuation_basis", s("retained-base-amounts")),
        ]);
        human.push_str(&format!("Scope: one book, functional currency {unit}; retained base amounts verified under their original laws.\n"));
        let quantities = statement.excluded_quantity_units.as_ref().map(|excluded| {
            excluded
                .iter()
                .map(|unit| (Some(unit.column.as_str()), unit.unit.as_str(), unit.legs))
                .collect::<Vec<ExcludedQuantity<'_>>>()
        });
        fields.push((
            EXCLUDED_QUANTITY_UNITS,
            quantities
                .as_deref()
                .map_or(Json::Null, excluded_quantities_json),
        ));
        if let Some(note) = quantities
            .as_deref()
            .and_then(|quantities| excluded_quantities_note(quantities, &unit))
        {
            human.push_str(&note);
            human.push('\n');
        }
    } else {
        fields.push((EXCLUDED_QUANTITY_UNITS, Json::Null));
        fields.extend([
            ("functional", Json::Bool(false)),
            ("base_unit", Json::Null),
            ("valuation_basis", s("native-amounts")),
        ]);
        human.push_str(
            "Scope: one book, exact native units; no FX conversion or presentation rounding.\n",
        );
    }
    Ok((fields, human))
}

/// Name the periods of a multi-period column that were not closed at the
/// statement's own coordinate (`fa-r8zg.35`). That coordinate decides, never
/// the head, so a replay names the same periods as the original.
fn with_incomplete_periods(
    (mut fields, mut human): StatementPresentation,
    scope: &fa::ReadScope<'_>,
    statement: &Statement,
) -> Result<StatementPresentation, Fail> {
    let ranges: BTreeSet<&str> = statement
        .columns
        .iter()
        .filter(|column| column.periods.len() > 1)
        .flat_map(|column| column.periods.iter().map(String::as_str))
        .collect();
    if ranges.is_empty() {
        return Ok((fields, human));
    }
    let known_at = Some(CommitSeq(statement.known_at));
    let mut incomplete = Vec::new();
    for code in ranges {
        let closed = scope.period_at(code, known_at)??.is_some_and(|period| {
            matches!(
                period.state,
                fa_time::PeriodState::Closed | fa_time::PeriodState::Locked
            )
        });
        if !closed {
            incomplete.push(code.to_string());
        }
    }
    if !incomplete.is_empty() {
        human.push_str(&format!(
            "Incomplete: not closed at this coordinate: {}\n",
            incomplete.join(", ")
        ));
    }
    for (name, value) in &mut fields {
        if *name == INCOMPLETE_PERIODS {
            *value = Json::Arr(incomplete.iter().map(s).collect());
        }
    }
    Ok((fields, human))
}

const PRESENT_EXAMPLE: &str = "fa statement balance-sheet --for FY2026-P03 --present-in thousands [--rounding HalfEven] --json";

/// A statement presented in whole units, thousands or millions (plan §12.1
/// presentation rounding): how many decimal places of the unit to drop
/// beyond its scale, and the registered rounding law.
#[derive(Clone, Copy, Debug)]
struct PresentationRequest {
    name: &'static str,
    extra_digits: u8,
    law: fa_money::RoundingLaw,
}

struct PresentedStatementOutput {
    display: StatementPresentation,
    units: Vec<fa::PresentedStatement>,
}

/// `--present-in units|thousands|millions [--rounding <law>]`, checked
/// before the book is read. `--rounding` alone is refused.
fn presentation_request(args: &Args) -> Result<Option<PresentationRequest>, Fail> {
    let law = match args.flag("--rounding") {
        None => None,
        Some(name) => Some(fa_money::RoundingLaw::from_name(name).ok_or_else(|| {
            usage(
                format!("--rounding `{name}` is not a registered rounding law"),
                "--rounding HalfUp|HalfDown|HalfEven|HalfAwayFromZero|HalfTowardZero|Ceiling|Floor|TowardZero|AwayFromZero (registries/rounding_laws.toml)",
            )
        })?),
    };
    let Some(present_in) = args.flag("--present-in") else {
        return match law {
            Some(_) => Err(usage(
                "--rounding applies only with --present-in",
                PRESENT_EXAMPLE,
            )),
            None => Ok(None),
        };
    };
    let (name, extra_digits) = match present_in {
        "units" => ("units", 0),
        "thousands" => ("thousands", 3),
        "millions" => ("millions", 6),
        other => {
            return Err(usage(
                format!("--present-in `{other}` is not a presentation scale"),
                "--present-in units|thousands|millions",
            ));
        }
    };
    Ok(Some(PresentationRequest {
        name,
        extra_digits,
        law: law.unwrap_or(fa_money::RoundingLaw::HalfEven),
    }))
}

/// The statement presented per unit under the request: every line divided
/// by 10^(unit scale + extra digits) under the rounding law, with an explicit
/// residual line before any total whose rounded operands do not sum to its
/// rounded value (fa_statements::custom::apply_presentation_rounding), so the
/// presented statement foots. The exact statement is unchanged; its
/// certificate (when retained) binds the exact amounts.
fn present_statement(
    statement: &Statement,
    units: &fa_money::UnitRegistry,
    request: PresentationRequest,
) -> Result<PresentedStatementOutput, Fail> {
    let definition = fa::CustomStatementDefinition::from_builtin(
        &StatementDefinition::embedded(&statement.definition_name)
            .map_err(|e| Fail::Internal(format!("statement definition: {e}")))?,
    );
    let mut unit_ids: Vec<u32> = statement.lines.iter().map(|l| l.unit_id).collect();
    unit_ids.sort_unstable();
    unit_ids.dedup();
    let mut blocks = Vec::new();
    let mut unit_presentations = Vec::new();
    let mut human = format!(
        "{} presented in {} ({:?})",
        statement.definition_name, request.name, request.law
    );
    for unit_id in unit_ids {
        let unit = units.get(fa_money::UnitId(unit_id)).ok_or_else(|| {
            amount_corruption(fa_money::AmountError::UnknownUnit(unit_id.to_string()))
        })?;
        let digits = unit
            .scale
            .checked_add(request.extra_digits)
            .ok_or_else(|| {
                usage(
                    format!("{} cannot be presented in {}", unit.code, request.name),
                    "--present-in units",
                )
            })?;
        let mut single = statement.clone();
        single.lines.retain(|l| l.unit_id == unit_id);
        let presented = fa::apply_presentation_rounding(
            &single,
            &definition,
            &fa::PresentationRoundingSpec {
                rounding_law: request.law,
                scale_reduction_digits: digits,
                residual_line_code: "presentation_rounding".into(),
                residual_line_label: "Presentation rounding".into(),
            },
        )
        .map_err(|e| usage(format!("presentation: {e}"), PRESENT_EXAMPLE))?;
        let digest = presented
            .digest()
            .map_err(|e| Fail::Internal(format!("presented statement digest: {e}")))?;
        let mut lines = Vec::with_capacity(presented.lines.len());
        for line in &presented.lines {
            let errors = line
                .rounding_errors
                .iter()
                .map(|e| render_amount(Amount::new(fa_money::UnitId(unit_id), *e), units).map(s))
                .collect::<Result<Vec<_>, _>>()?;
            human.push_str(&format!(
                "\n  {:<52} {}",
                line.label,
                line.presented_amounts
                    .iter()
                    .map(i128::to_string)
                    .collect::<Vec<_>>()
                    .join("  ")
            ));
            lines.push(obj(vec![
                ("code", s(&line.code)),
                ("label", s(&line.label)),
                (
                    "presented",
                    Json::Arr(
                        line.presented_amounts
                            .iter()
                            .map(|a| Json::Int(*a))
                            .collect(),
                    ),
                ),
                ("rounding_error", Json::Arr(errors)),
                ("residual", Json::Bool(line.is_residual_line)),
            ]));
        }
        blocks.push(obj(vec![
            ("unit", s(&unit.code)),
            ("divisor", Json::Int(presented.divisor)),
            ("digest", s(hex(&digest.0))),
            ("lines", Json::Arr(lines)),
        ]));
        unit_presentations.push(presented);
    }
    let fields = vec![
        ("definition", s(&statement.definition_name)),
        ("present_in", s(request.name)),
        ("rounding_law", s(format!("{:?}", request.law))),
        (
            "columns",
            Json::Arr(statement.columns.iter().map(|c| s(&c.label)).collect()),
        ),
        ("units", Json::Arr(blocks)),
    ];
    Ok(PresentedStatementOutput {
        display: (fields, human),
        units: unit_presentations,
    })
}

fn emit_statement(
    out: &Out,
    statement: &Statement,
    (fields, human): StatementPresentation,
    certificate: Option<&str>,
) {
    out.known_at(CommitSeq(statement.known_at));
    let periods: Vec<String> = statement
        .columns
        .iter()
        .flat_map(|column| column.periods.iter().cloned())
        .collect();
    out.effective(periods_selector(&periods));
    out.event_with_certificate("statement", fields, &human, certificate);
}

/// Original and verified replay share the exact same checked presentation.
pub(crate) fn render_statement(
    out: &Out,
    book: &Book,
    capability: &Capability,
    statement: &Statement,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let units = crate::cli::units_at_known_at(book, CommitSeq(statement.known_at));
    let rendered = with_incomplete_periods(
        statement_presentation(statement, &units)?,
        &book.read_scope(capability.holder(), capability)??,
        statement,
    )?;
    emit_statement(out, statement, rendered, certificate);
    Ok(())
}

/// The functional replay retains its valuation basis through the typed
/// output rather than rendering committed base amounts as native currency.
pub(crate) fn render_functional_statement(
    out: &Out,
    book: &Book,
    capability: &Capability,
    statement: &Statement,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let units = crate::cli::units_at_known_at(book, CommitSeq(statement.known_at));
    let rendered = with_incomplete_periods(
        statement_presentation_basis(statement, &units, true)?,
        &book.read_scope(capability.holder(), capability)??,
        statement,
    )?;
    emit_statement(out, statement, rendered, certificate);
    Ok(())
}
