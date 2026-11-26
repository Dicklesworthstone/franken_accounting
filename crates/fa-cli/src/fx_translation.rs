//! CLI surface for journal-derived current-rate FX translation, CTA
//! deconsolidation recycling plans, and temporal-method FX remeasurement
//! (`fa fx translate`, `fa fx remeasure`; plan §12.4, bead `fa-q3cx`).

use std::collections::{BTreeMap, BTreeSet};

use fa::fx_translation::{
    CtaRecyclingPlanSpec, CtaRollForwardSchedule, EquityLayerSpec, FxRemeasurementRequest,
    FxTranslationRequest, RemeasurementBasis, RemeasurementEntryPlanSpec, RemeasurementLineResult,
    TranslationItemKind, TranslationLineResult,
};
use fa_model::{AccountType, EntryPayload, Oid};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_policy::{Capability, Op};
use fa_time::DateDay;
use fgdb_types::VId;

use crate::args::Args;
use crate::cli::{Ctx, Fail, hex, known_at_read_flag, registered_unit_code, render_amount, usage};
use crate::json::{Json, obj, s};

const TRANSLATE_USAGE: &str = "fa fx translate --period <code_normal> --reporting-unit <UNIT> --closing-rate D:<oid> --average-rate D:<oid> [--historical-rate D:<oid>]... [--equity-date <code>=YYYY-MM-DD[:current]]... [--dividend-account <code>=YYYY-MM-DD]... [--retained-earnings <code>]... [--prior-re-source \"<amount>\"] [--prior-re-target \"<amount>\"] [--prior-cumulative \"<amount>\"] [--entity <code>] [--as-known-at HEAD|<seq>|<RFC3339>] [--recycle-cta --cta-account <code> --disposal-account <code> --key <K> [--description TEXT]]";
const REMEASURE_USAGE: &str = "fa fx remeasure --period <code_normal> --record-unit <UNIT> --closing-rate D:<oid> --average-rate D:<oid> [--historical-rate D:<oid>]... [--non-monetary <code>=YYYY-MM-DD]... [--historical-cost <code>=YYYY-MM-DD]... [--retained-earnings <code>]... [--prior-re-source \"<amount>\"] [--prior-re-target \"<amount>\"] [--prior-cumulative \"<amount>\"] [--entity <code>] [--as-known-at HEAD|<seq>|<RFC3339>] [--plan-entry --adjustment-account <code> --gain-loss-account <code> --key <K> [--description TEXT]]";

const GLOBAL_FLAGS: &[&str] = &[
    "--book", "--keys", "--as", "--via", "--format", "--token", "--grant",
];
const GLOBAL_SWITCHES: &[&str] = &["--json", "--help", "--version", "--no-color", "--yes"];

fn check_options(
    args: &Args,
    flags: &[&str],
    repeat_flags: &[&str],
    switches: &[&str],
    example: &str,
) -> Result<(), Fail> {
    for (flag, values) in &args.flags {
        if !flags.contains(&flag.as_str()) && !GLOBAL_FLAGS.contains(&flag.as_str()) {
            return Err(usage(
                format!("{flag} is not used by this FX operation"),
                example,
            ));
        }
        if values.len() > 1 && *flag != "--grant" && !repeat_flags.contains(&flag.as_str()) {
            return Err(usage(format!("{flag} must be supplied only once"), example));
        }
    }
    let mut seen = BTreeSet::new();
    for switch in &args.switches {
        if !switches.contains(&switch.as_str()) && !GLOBAL_SWITCHES.contains(&switch.as_str()) {
            return Err(usage(
                format!("{switch} is not used by this FX operation"),
                example,
            ));
        }
        if !seen.insert(switch) {
            return Err(usage(
                format!("{switch} must be supplied only once"),
                example,
            ));
        }
    }
    Ok(())
}

fn required<'a>(args: &'a Args, flag: &str, example: &str) -> Result<&'a str, Fail> {
    let Some(value) = args.flag(flag) else {
        return Err(usage(format!("{flag} is required"), example));
    };
    if value.trim().is_empty() {
        return Err(usage(format!("{flag} must not be blank"), example));
    }
    Ok(value)
}

fn parse_rate_oid(text: &str, flag: &str, example: &str) -> Result<Oid, Fail> {
    let raw = text.strip_prefix("D:").ok_or_else(|| {
        usage(
            format!("{flag} must cite a retained Rate document as D:<64-hex-oid>"),
            example,
        )
    })?;
    let bytes = crate::document::hex32(raw, flag)?;
    Ok(Oid(bytes))
}

fn parse_unit(code: &str, units: &UnitRegistry, flag: &str, example: &str) -> Result<UnitId, Fail> {
    units.lookup(code).ok_or_else(|| {
        usage(
            format!("{flag} unknown registered currency/unit `{code}`"),
            example,
        )
    })
}

fn parse_signed_carryover(
    args: &Args,
    flag: &str,
    expected_unit: UnitId,
    units: &UnitRegistry,
    example: &str,
) -> Result<i128, Fail> {
    let Some(raw) = args.flag(flag) else {
        return Ok(0);
    };
    let amount = Amount::parse(raw, units)
        .map_err(|err| usage(format!("{flag} `{raw}`: {err}"), example))?;
    if amount.unit != expected_unit {
        let expected_code = registered_unit_code(expected_unit, units)?;
        return Err(usage(
            format!("{flag} must be denominated in {expected_code}"),
            example,
        ));
    }
    Ok(amount.mantissa)
}

fn parse_code_date(spec: &str, flag: &str, example: &str) -> Result<(String, DateDay), Fail> {
    let Some((code, date_str)) = spec.split_once('=') else {
        return Err(usage(
            format!("{flag} `{spec}` must have the form <account-code>=YYYY-MM-DD"),
            example,
        ));
    };
    if code.trim().is_empty() {
        return Err(usage(
            format!("{flag} account code must not be empty"),
            example,
        ));
    }
    let day = DateDay::parse(date_str)
        .map_err(|err| usage(format!("{flag} date `{date_str}`: {err}"), example))?;
    Ok((code.to_string(), day))
}

fn parse_equity_date(spec: &str, example: &str) -> Result<(String, EquityLayerSpec), Fail> {
    let Some((code, rhs)) = spec.split_once('=') else {
        return Err(usage(
            format!(
                "--equity-date `{spec}` must have the form <account-code>=YYYY-MM-DD[:current]"
            ),
            example,
        ));
    };
    if code.trim().is_empty() {
        return Err(usage(
            "--equity-date account code must not be empty",
            example,
        ));
    }
    let (date_str, is_current_period_activity) = match rhs.split_once(':') {
        Some((date_part, "current")) => (date_part, true),
        Some((_, other)) => {
            return Err(usage(
                format!("--equity-date suffix `:{other}` is unknown; use `:current` or omit it"),
                example,
            ));
        }
        None => (rhs, false),
    };
    let originating_date = DateDay::parse(date_str)
        .map_err(|err| usage(format!("--equity-date date `{date_str}`: {err}"), example))?;
    Ok((
        code.to_string(),
        EquityLayerSpec {
            originating_date,
            is_current_period_activity,
        },
    ))
}

fn resolve_account(
    by_code: &BTreeMap<String, VId>,
    code: &str,
    flag: &str,
    example: &str,
) -> Result<VId, Fail> {
    by_code.get(code).copied().ok_or_else(|| {
        usage(
            format!("{flag} unknown account code `{code}` at the selected prefix"),
            example,
        )
    })
}

fn require_read(capability: &Capability) -> Result<(), Fail> {
    fa_policy::require(capability, Op::Read, "FX translation/remeasurement")
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))
}

fn admit_whole_book_read(book: &fa::Book, capability: &Capability) -> Result<(), Fail> {
    fa_policy::admit_read(capability, capability.holder(), book.context().book_id)
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.read_scope(capability.holder(), capability)??;
    Ok(())
}

fn side_str(side: Side) -> &'static str {
    match side {
        Side::Debit => "debit",
        Side::Credit => "credit",
    }
}

fn account_type_str(kind: AccountType) -> &'static str {
    match kind {
        AccountType::ASSET => "Asset",
        AccountType::LIABILITY => "Liability",
        AccountType::EQUITY => "Equity",
        AccountType::REVENUE => "Revenue",
        AccountType::EXPENSE => "Expense",
        _ => "Statistical",
    }
}

fn translation_line_json(
    line: &TranslationLineResult,
    by_vid: &BTreeMap<VId, String>,
    units: &UnitRegistry,
) -> Result<Json, Fail> {
    let code = by_vid
        .get(&line.account)
        .ok_or_else(|| Fail::Internal("translated line names a missing account".into()))?;
    let (kind_str, historical_date) = match line.kind {
        TranslationItemKind::Asset => ("asset", None),
        TranslationItemKind::Liability => ("liability", None),
        TranslationItemKind::ContributedEquity { originating_date } => {
            ("contributed_equity", Some(originating_date))
        }
        TranslationItemKind::Revenue => ("revenue", None),
        TranslationItemKind::Expense => ("expense", None),
        TranslationItemKind::Dividend { declaration_date } => ("dividend", Some(declaration_date)),
    };
    Ok(obj(vec![
        ("account", s(code)),
        ("account_vid", s(format!("{:032x}", line.account.0))),
        ("kind", s(kind_str)),
        (
            "historical_date",
            historical_date.map_or(Json::Null, |d| s(d.render())),
        ),
        ("side", s(side_str(line.side))),
        (
            "functional_amount",
            s(render_amount(line.functional_amount, units)?),
        ),
        (
            "reporting_amount",
            s(render_amount(line.reporting_amount, units)?),
        ),
        ("rate_doc_commit", s(hex(&line.rate_doc_commit))),
        ("rate_purpose", s(line.rate_purpose.as_str())),
    ]))
}

fn cta_schedule_json(
    schedule: &CtaRollForwardSchedule,
    reporting_unit: UnitId,
    units: &UnitRegistry,
) -> Result<Json, Fail> {
    let fmt = |mantissa| render_amount(Amount::new(reporting_unit, mantissa), units).map(s);
    Ok(obj(vec![
        (
            "prior_cumulative_cta_credit",
            fmt(schedule.prior_cumulative_cta_credit)?,
        ),
        (
            "opening_net_assets_retranslation",
            fmt(schedule.opening_net_assets_retranslation)?,
        ),
        (
            "period_net_income_spread",
            fmt(schedule.period_net_income_spread)?,
        ),
        (
            "equity_and_dividend_spread",
            fmt(schedule.equity_and_dividend_spread)?,
        ),
        ("delta_cta_credit", fmt(schedule.delta_cta_credit)?),
        (
            "ending_cumulative_cta_credit",
            fmt(schedule.ending_cumulative_cta_credit)?,
        ),
    ]))
}

fn remeasurement_line_json(
    line: &RemeasurementLineResult,
    by_vid: &BTreeMap<VId, String>,
    units: &UnitRegistry,
) -> Result<Json, Fail> {
    let code = by_vid
        .get(&line.account)
        .ok_or_else(|| Fail::Internal("remeasured line names a missing account".into()))?;
    let (basis_str, historical_date) = match line.basis {
        RemeasurementBasis::MonetaryClosing => ("monetary_closing", None),
        RemeasurementBasis::NonMonetaryHistorical { acquisition_date } => {
            ("non_monetary_historical", Some(acquisition_date))
        }
        RemeasurementBasis::HistoricalCostAllocation { acquisition_date } => {
            ("historical_cost_allocation", Some(acquisition_date))
        }
        RemeasurementBasis::FlowAverage => ("flow_average", None),
    };
    Ok(obj(vec![
        ("account", s(code)),
        ("account_vid", s(format!("{:032x}", line.account.0))),
        ("account_type", s(account_type_str(line.account_type))),
        ("basis", s(basis_str)),
        (
            "historical_date",
            historical_date.map_or(Json::Null, |d| s(d.render())),
        ),
        ("side", s(side_str(line.side))),
        (
            "record_amount",
            s(render_amount(line.record_amount, units)?),
        ),
        (
            "functional_amount",
            s(render_amount(line.functional_amount, units)?),
        ),
        ("rate_doc_commit", s(hex(&line.rate_doc_commit))),
        ("rate_purpose", s(line.rate_purpose.as_str())),
    ]))
}

fn proposed_entry_json(
    proposal: &EntryPayload,
    proposal_digest: &[u8; 32],
    by_vid: &BTreeMap<VId, String>,
    units: &UnitRegistry,
) -> Result<Json, Fail> {
    let mut legs = Vec::with_capacity(proposal.legs.len());
    for (ordinal, leg) in proposal.legs.iter().enumerate() {
        let code = by_vid
            .get(&leg.account_ref)
            .ok_or_else(|| Fail::Internal("proposed FX leg names a missing account".into()))?;
        legs.push(obj(vec![
            ("ordinal", Json::Int(ordinal as i128)),
            ("account", s(code)),
            ("account_vid", s(format!("{:032x}", leg.account_ref.0))),
            ("side", s(side_str(leg.side))),
            ("amount", s(render_amount(leg.amount, units)?)),
        ]));
    }
    Ok(obj(vec![
        ("proposal_digest", s(hex(proposal_digest))),
        ("effective_date", s(proposal.effective_date.render())),
        ("class", s(proposal.class.name().unwrap_or("Unknown"))),
        ("legs", Json::Arr(legs)),
    ]))
}

pub(crate) fn translate(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    check_options(
        args,
        &[
            "--period",
            "--reporting-unit",
            "--closing-rate",
            "--average-rate",
            "--historical-rate",
            "--prior-re-source",
            "--prior-re-target",
            "--prior-cumulative",
            "--equity-date",
            "--dividend-account",
            "--retained-earnings",
            "--entity",
            "--as-known-at",
            "--cta-account",
            "--disposal-account",
            "--key",
            "--description",
        ],
        &[
            "--historical-rate",
            "--equity-date",
            "--dividend-account",
            "--retained-earnings",
        ],
        &["--recycle-cta"],
        TRANSLATE_USAGE,
    )?;

    let period = required(args, "--period", TRANSLATE_USAGE)?.to_string();
    let reporting_unit_code = required(args, "--reporting-unit", TRANSLATE_USAGE)?;
    let closing_oid = parse_rate_oid(
        required(args, "--closing-rate", TRANSLATE_USAGE)?,
        "--closing-rate",
        TRANSLATE_USAGE,
    )?;
    let average_oid = parse_rate_oid(
        required(args, "--average-rate", TRANSLATE_USAGE)?,
        "--average-rate",
        TRANSLATE_USAGE,
    )?;
    let mut historical_oids = Vec::new();
    let mut seen_hist = BTreeSet::new();
    for value in args.flag_all("--historical-rate") {
        let oid = parse_rate_oid(value, "--historical-rate", TRANSLATE_USAGE)?;
        if !seen_hist.insert(oid) {
            return Err(usage(
                format!("duplicate --historical-rate document `{value}`"),
                TRANSLATE_USAGE,
            ));
        }
        historical_oids.push(oid);
    }

    if let Some(entity) = args.flag("--entity")
        && entity.trim().is_empty()
    {
        return Err(usage("--entity must not be blank", TRANSLATE_USAGE));
    }

    let mut equity_specs = Vec::new();
    let mut seen_equity = BTreeSet::new();
    for value in args.flag_all("--equity-date") {
        let (code, spec) = parse_equity_date(value, TRANSLATE_USAGE)?;
        if !seen_equity.insert(code.clone()) {
            return Err(usage(
                format!("duplicate --equity-date for account `{code}`"),
                TRANSLATE_USAGE,
            ));
        }
        equity_specs.push((code, spec));
    }
    let mut dividend_specs = Vec::new();
    let mut seen_dividends = BTreeSet::new();
    for value in args.flag_all("--dividend-account") {
        let (code, day) = parse_code_date(value, "--dividend-account", TRANSLATE_USAGE)?;
        if !seen_dividends.insert(code.clone()) {
            return Err(usage(
                format!("duplicate --dividend-account `{code}`"),
                TRANSLATE_USAGE,
            ));
        }
        dividend_specs.push((code, day));
    }
    let mut retained_codes = Vec::new();
    let mut seen_retained = BTreeSet::new();
    for value in args.flag_all("--retained-earnings") {
        if value.trim().is_empty() {
            return Err(usage(
                "--retained-earnings account code must not be empty",
                TRANSLATE_USAGE,
            ));
        }
        if !seen_retained.insert(value.to_string()) {
            return Err(usage(
                format!("duplicate --retained-earnings account `{value}`"),
                TRANSLATE_USAGE,
            ));
        }
        retained_codes.push(value.to_string());
    }
    for code in &seen_equity {
        if seen_dividends.contains(code) {
            return Err(usage(
                format!(
                    "account `{code}` cannot appear in both --equity-date and --dividend-account"
                ),
                TRANSLATE_USAGE,
            ));
        }
        if seen_retained.contains(code) {
            return Err(usage(
                format!(
                    "account `{code}` cannot appear in both --equity-date and --retained-earnings"
                ),
                TRANSLATE_USAGE,
            ));
        }
    }
    for code in &seen_dividends {
        if seen_retained.contains(code) {
            return Err(usage(
                format!(
                    "account `{code}` cannot appear in both --dividend-account and --retained-earnings"
                ),
                TRANSLATE_USAGE,
            ));
        }
    }

    let recycle_flag = args.switch("--recycle-cta");
    let recycle_args = if recycle_flag {
        let cta_code = required(args, "--cta-account", TRANSLATE_USAGE)?.to_string();
        let disposal_code = required(args, "--disposal-account", TRANSLATE_USAGE)?.to_string();
        if cta_code == disposal_code {
            return Err(usage(
                "--cta-account and --disposal-account must be distinct",
                TRANSLATE_USAGE,
            ));
        }
        let key = required(args, "--key", TRANSLATE_USAGE)?.to_string();
        Some((
            cta_code,
            disposal_code,
            key,
            args.flag("--description").map(str::to_string),
        ))
    } else {
        if args.flag("--cta-account").is_some()
            || args.flag("--disposal-account").is_some()
            || args.flag("--key").is_some()
            || args.flag("--description").is_some()
        {
            return Err(usage(
                "--cta-account, --disposal-account, --key and --description require --recycle-cta",
                TRANSLATE_USAGE,
            ));
        }
        None
    };

    let capability = ctx.capability(args, &["read"])?;
    require_read(&capability)?;

    let out = &ctx.out;
    let mut captured = None;
    ctx.books.open_admitted(args, |book| {
        admit_whole_book_read(book, &capability)?;
        let (requested_at, _) = known_at_read_flag(args, book, out, &capability)?;
        let at = book
            .read_scope(capability.holder(), &capability)??
            .admit_whole_book(requested_at)??;

        let units = book.context().units.clone();
        let functional_unit = book.spec()?.base_unit;
        let reporting_unit = parse_unit(
            reporting_unit_code,
            &units,
            "--reporting-unit",
            TRANSLATE_USAGE,
        )?;
        let prior_re_func = parse_signed_carryover(
            args,
            "--prior-re-source",
            functional_unit,
            &units,
            TRANSLATE_USAGE,
        )?;
        let prior_re_rep = parse_signed_carryover(
            args,
            "--prior-re-target",
            reporting_unit,
            &units,
            TRANSLATE_USAGE,
        )?;
        let prior_cta = parse_signed_carryover(
            args,
            "--prior-cumulative",
            reporting_unit,
            &units,
            TRANSLATE_USAGE,
        )?;

        let accounts = book.accounts_at(at, &capability)??;
        let by_code: BTreeMap<String, VId> = accounts
            .iter()
            .map(|row| (row.code.clone(), row.vid))
            .collect();
        let by_vid: BTreeMap<VId, String> = accounts
            .into_iter()
            .map(|row| (row.vid, row.code))
            .collect();

        let mut retained_earnings_accounts = BTreeSet::new();
        for code in &retained_codes {
            let vid = resolve_account(&by_code, code, "--retained-earnings", TRANSLATE_USAGE)?;
            if !retained_earnings_accounts.insert(vid) {
                return Err(usage(
                    format!("duplicate --retained-earnings account `{code}`"),
                    TRANSLATE_USAGE,
                ));
            }
        }
        let mut equity_dates = BTreeMap::new();
        for (code, spec) in &equity_specs {
            let vid = resolve_account(&by_code, code, "--equity-date", TRANSLATE_USAGE)?;
            if equity_dates.insert(vid, *spec).is_some() {
                return Err(usage(
                    format!("duplicate --equity-date for account `{code}`"),
                    TRANSLATE_USAGE,
                ));
            }
        }
        let mut dividend_dates = BTreeMap::new();
        for (code, day) in &dividend_specs {
            let vid = resolve_account(&by_code, code, "--dividend-account", TRANSLATE_USAGE)?;
            if dividend_dates.insert(vid, *day).is_some() {
                return Err(usage(
                    format!("duplicate --dividend-account `{code}`"),
                    TRANSLATE_USAGE,
                ));
            }
        }

        let recycle_cta = if let Some((cta_code, disposal_code, key, description)) =
            recycle_args.as_ref()
        {
            Some(CtaRecyclingPlanSpec {
                cta_account: resolve_account(&by_code, cta_code, "--cta-account", TRANSLATE_USAGE)?,
                disposal_gain_loss_account: resolve_account(
                    &by_code,
                    disposal_code,
                    "--disposal-account",
                    TRANSLATE_USAGE,
                )?,
                idempotency_key: key.clone(),
                description: description.clone(),
            })
        } else {
            None
        };

        let request = FxTranslationRequest {
            period: period.clone(),
            reporting_unit,
            closing_rate_document: closing_oid,
            average_rate_document: average_oid,
            historical_rate_documents: historical_oids.clone(),
            entity: args.flag("--entity").map(str::to_string),
            known_at: Some(at),
            prior_retained_earnings_functional: prior_re_func,
            prior_retained_earnings_reporting: prior_re_rep,
            prior_cumulative_cta_credit: prior_cta,
            retained_earnings_accounts,
            equity_dates,
            dividend_dates,
            recycle_cta,
        };
        let outcome = book.translate_fx_period(&request, &capability)??;
        captured = Some((outcome, by_vid, units));
        Ok(())
    })?;

    let (outcome, by_vid, units) =
        captured.ok_or_else(|| Fail::Internal("FX translation outcome is missing".into()))?;
    let stmt = &outcome.statement;
    let func_code = registered_unit_code(stmt.functional_unit, &units)?;
    let rep_code = registered_unit_code(stmt.reporting_unit, &units)?;
    let fmt_rep = |mantissa| render_amount(Amount::new(stmt.reporting_unit, mantissa), &units);

    let mut lines_json = Vec::with_capacity(stmt.lines.len());
    for line in &stmt.lines {
        lines_json.push(translation_line_json(line, &by_vid, &units)?);
    }
    let cta_json = cta_schedule_json(&stmt.cta_schedule, stmt.reporting_unit, &units)?;
    let recycling_json = match (
        outcome.recycling_proposal.as_ref(),
        outcome.recycling_proposal_digest.as_ref(),
    ) {
        (Some(proposal), Some(digest)) => proposed_entry_json(proposal, digest, &by_vid, &units)?,
        _ => Json::Null,
    };

    let mut human = format!(
        "Current-rate FX translation for {} (period end {}, recorded through {})\n{} -> {} | certificate {} (verified={})\nAssets: {} | Liabilities: {} | Contributed equity: {}\nRevenue: {} | Expense: {} | Translated net income: {} | Dividends: {}\nRetained earnings: prior {} -> ending {}\nCTA (credit-positive): prior {} | delta {} | ending {}\n  opening net assets retranslation: {} | net income spread: {} | equity/dividend spread: {}",
        stmt.period,
        stmt.period_end.render(),
        outcome.known_at.0,
        func_code,
        rep_code,
        hex(&stmt.certificate_digest),
        outcome.verified,
        fmt_rep(stmt.total_assets_reporting)?,
        fmt_rep(stmt.total_liabilities_reporting)?,
        fmt_rep(stmt.total_contributed_equity_reporting)?,
        fmt_rep(stmt.total_revenue_reporting)?,
        fmt_rep(stmt.total_expense_reporting)?,
        fmt_rep(stmt.translated_net_income_reporting)?,
        fmt_rep(stmt.total_dividends_reporting)?,
        fmt_rep(stmt.prior_retained_earnings_reporting)?,
        fmt_rep(stmt.ending_retained_earnings_reporting)?,
        fmt_rep(stmt.cta_schedule.prior_cumulative_cta_credit)?,
        fmt_rep(stmt.cta_schedule.delta_cta_credit)?,
        fmt_rep(stmt.cta_schedule.ending_cumulative_cta_credit)?,
        fmt_rep(stmt.cta_schedule.opening_net_assets_retranslation)?,
        fmt_rep(stmt.cta_schedule.period_net_income_spread)?,
        fmt_rep(stmt.cta_schedule.equity_and_dividend_spread)?,
    );
    if let Some(digest) = outcome.recycling_proposal_digest.as_ref() {
        human.push_str(&format!(
            "\nCTA deconsolidation recycling proposal {} (review only; nothing published)",
            hex(digest)
        ));
    }

    ctx.out.known_at(outcome.known_at);
    ctx.out.effective(format!("period:{}", stmt.period));
    ctx.out.event(
        "fx_translation_computed",
        vec![
            ("period", s(&stmt.period)),
            ("period_end", s(stmt.period_end.render())),
            ("known_at", Json::Int(i128::from(outcome.known_at.0))),
            ("entity", outcome.entity.as_ref().map_or(Json::Null, s)),
            ("functional_unit", s(&func_code)),
            ("reporting_unit", s(&rep_code)),
            (
                "closing_rate_document",
                s(hex(&outcome.closing_rate_document.0)),
            ),
            (
                "average_rate_document",
                s(hex(&outcome.average_rate_document.0)),
            ),
            (
                "historical_rate_documents",
                Json::Arr(
                    outcome
                        .historical_rate_documents
                        .iter()
                        .map(|oid| s(hex(&oid.0)))
                        .collect(),
                ),
            ),
            ("lines", Json::Arr(lines_json)),
            ("total_assets", s(fmt_rep(stmt.total_assets_reporting)?)),
            (
                "total_liabilities",
                s(fmt_rep(stmt.total_liabilities_reporting)?),
            ),
            (
                "total_contributed_equity",
                s(fmt_rep(stmt.total_contributed_equity_reporting)?),
            ),
            ("total_revenue", s(fmt_rep(stmt.total_revenue_reporting)?)),
            ("total_expense", s(fmt_rep(stmt.total_expense_reporting)?)),
            (
                "translated_net_income",
                s(fmt_rep(stmt.translated_net_income_reporting)?),
            ),
            (
                "total_dividends",
                s(fmt_rep(stmt.total_dividends_reporting)?),
            ),
            (
                "prior_retained_earnings",
                s(fmt_rep(stmt.prior_retained_earnings_reporting)?),
            ),
            (
                "ending_retained_earnings",
                s(fmt_rep(stmt.ending_retained_earnings_reporting)?),
            ),
            ("cta_schedule", cta_json),
            ("certificate_digest", s(hex(&stmt.certificate_digest))),
            ("verified", Json::Bool(outcome.verified)),
            ("recycling_proposal", recycling_json),
        ],
        &human,
    );
    Ok(())
}

pub(crate) fn remeasure(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    check_options(
        args,
        &[
            "--period",
            "--record-unit",
            "--closing-rate",
            "--average-rate",
            "--historical-rate",
            "--prior-re-source",
            "--prior-re-target",
            "--prior-cumulative",
            "--non-monetary",
            "--historical-cost",
            "--retained-earnings",
            "--entity",
            "--as-known-at",
            "--adjustment-account",
            "--gain-loss-account",
            "--key",
            "--description",
        ],
        &[
            "--historical-rate",
            "--non-monetary",
            "--historical-cost",
            "--retained-earnings",
        ],
        &["--plan-entry"],
        REMEASURE_USAGE,
    )?;

    let period = required(args, "--period", REMEASURE_USAGE)?.to_string();
    let record_unit_code = required(args, "--record-unit", REMEASURE_USAGE)?;
    let closing_oid = parse_rate_oid(
        required(args, "--closing-rate", REMEASURE_USAGE)?,
        "--closing-rate",
        REMEASURE_USAGE,
    )?;
    let average_oid = parse_rate_oid(
        required(args, "--average-rate", REMEASURE_USAGE)?,
        "--average-rate",
        REMEASURE_USAGE,
    )?;
    let mut historical_oids = Vec::new();
    let mut seen_hist = BTreeSet::new();
    for value in args.flag_all("--historical-rate") {
        let oid = parse_rate_oid(value, "--historical-rate", REMEASURE_USAGE)?;
        if !seen_hist.insert(oid) {
            return Err(usage(
                format!("duplicate --historical-rate document `{value}`"),
                REMEASURE_USAGE,
            ));
        }
        historical_oids.push(oid);
    }

    if let Some(entity) = args.flag("--entity")
        && entity.trim().is_empty()
    {
        return Err(usage("--entity must not be blank", REMEASURE_USAGE));
    }

    let mut non_monetary_specs = Vec::new();
    let mut seen_non_monetary = BTreeSet::new();
    for value in args.flag_all("--non-monetary") {
        let (code, day) = parse_code_date(value, "--non-monetary", REMEASURE_USAGE)?;
        if !seen_non_monetary.insert(code.clone()) {
            return Err(usage(
                format!("duplicate --non-monetary account `{code}`"),
                REMEASURE_USAGE,
            ));
        }
        non_monetary_specs.push((code, day));
    }
    let mut historical_cost_specs = Vec::new();
    let mut seen_hist_cost = BTreeSet::new();
    for value in args.flag_all("--historical-cost") {
        let (code, day) = parse_code_date(value, "--historical-cost", REMEASURE_USAGE)?;
        if !seen_hist_cost.insert(code.clone()) {
            return Err(usage(
                format!("duplicate --historical-cost account `{code}`"),
                REMEASURE_USAGE,
            ));
        }
        historical_cost_specs.push((code, day));
    }
    let mut retained_codes = Vec::new();
    let mut seen_retained = BTreeSet::new();
    for value in args.flag_all("--retained-earnings") {
        if value.trim().is_empty() {
            return Err(usage(
                "--retained-earnings account code must not be empty",
                REMEASURE_USAGE,
            ));
        }
        if !seen_retained.insert(value.to_string()) {
            return Err(usage(
                format!("duplicate --retained-earnings account `{value}`"),
                REMEASURE_USAGE,
            ));
        }
        retained_codes.push(value.to_string());
    }
    for code in &seen_non_monetary {
        if seen_hist_cost.contains(code) {
            return Err(usage(
                format!(
                    "account `{code}` cannot appear in both --non-monetary and --historical-cost"
                ),
                REMEASURE_USAGE,
            ));
        }
        if seen_retained.contains(code) {
            return Err(usage(
                format!(
                    "account `{code}` cannot appear in both --non-monetary and --retained-earnings"
                ),
                REMEASURE_USAGE,
            ));
        }
    }
    for code in &seen_hist_cost {
        if seen_retained.contains(code) {
            return Err(usage(
                format!(
                    "account `{code}` cannot appear in both --historical-cost and --retained-earnings"
                ),
                REMEASURE_USAGE,
            ));
        }
    }

    let plan_flag = args.switch("--plan-entry");
    let plan_args = if plan_flag {
        let adj_code = required(args, "--adjustment-account", REMEASURE_USAGE)?.to_string();
        let pnl_code = required(args, "--gain-loss-account", REMEASURE_USAGE)?.to_string();
        if adj_code == pnl_code {
            return Err(usage(
                "--adjustment-account and --gain-loss-account must be distinct",
                REMEASURE_USAGE,
            ));
        }
        let key = required(args, "--key", REMEASURE_USAGE)?.to_string();
        Some((
            adj_code,
            pnl_code,
            key,
            args.flag("--description").map(str::to_string),
        ))
    } else {
        if args.flag("--adjustment-account").is_some()
            || args.flag("--gain-loss-account").is_some()
            || args.flag("--key").is_some()
            || args.flag("--description").is_some()
        {
            return Err(usage(
                "--adjustment-account, --gain-loss-account, --key and --description require --plan-entry",
                REMEASURE_USAGE,
            ));
        }
        None
    };

    let capability = ctx.capability(args, &["read"])?;
    require_read(&capability)?;

    let out = &ctx.out;
    let mut captured = None;
    ctx.books.open_admitted(args, |book| {
        admit_whole_book_read(book, &capability)?;
        let (requested_at, _) = known_at_read_flag(args, book, out, &capability)?;
        let at = book
            .read_scope(capability.holder(), &capability)??
            .admit_whole_book(requested_at)??;

        let units = book.context().units.clone();
        let functional_unit = book.spec()?.base_unit;
        let record_unit = parse_unit(record_unit_code, &units, "--record-unit", REMEASURE_USAGE)?;
        let prior_re_rec = parse_signed_carryover(
            args,
            "--prior-re-source",
            record_unit,
            &units,
            REMEASURE_USAGE,
        )?;
        let prior_re_func = parse_signed_carryover(
            args,
            "--prior-re-target",
            functional_unit,
            &units,
            REMEASURE_USAGE,
        )?;
        let prior_cum_gain = parse_signed_carryover(
            args,
            "--prior-cumulative",
            functional_unit,
            &units,
            REMEASURE_USAGE,
        )?;

        let accounts = book.accounts_at(at, &capability)??;
        let by_code: BTreeMap<String, VId> = accounts
            .iter()
            .map(|row| (row.code.clone(), row.vid))
            .collect();
        let by_vid: BTreeMap<VId, String> = accounts
            .into_iter()
            .map(|row| (row.vid, row.code))
            .collect();

        let mut retained_earnings_accounts = BTreeSet::new();
        for code in &retained_codes {
            let vid = resolve_account(&by_code, code, "--retained-earnings", REMEASURE_USAGE)?;
            if !retained_earnings_accounts.insert(vid) {
                return Err(usage(
                    format!("duplicate --retained-earnings account `{code}`"),
                    REMEASURE_USAGE,
                ));
            }
        }
        let mut non_monetary_dates = BTreeMap::new();
        for (code, day) in &non_monetary_specs {
            let vid = resolve_account(&by_code, code, "--non-monetary", REMEASURE_USAGE)?;
            if non_monetary_dates.insert(vid, *day).is_some() {
                return Err(usage(
                    format!("duplicate --non-monetary account `{code}`"),
                    REMEASURE_USAGE,
                ));
            }
        }
        let mut historical_cost_dates = BTreeMap::new();
        for (code, day) in &historical_cost_specs {
            let vid = resolve_account(&by_code, code, "--historical-cost", REMEASURE_USAGE)?;
            if historical_cost_dates.insert(vid, *day).is_some() {
                return Err(usage(
                    format!("duplicate --historical-cost account `{code}`"),
                    REMEASURE_USAGE,
                ));
            }
        }

        let plan_entry = if let Some((adj_code, pnl_code, key, description)) = plan_args.as_ref() {
            Some(RemeasurementEntryPlanSpec {
                adjustment_account: resolve_account(
                    &by_code,
                    adj_code,
                    "--adjustment-account",
                    REMEASURE_USAGE,
                )?,
                gain_loss_account: resolve_account(
                    &by_code,
                    pnl_code,
                    "--gain-loss-account",
                    REMEASURE_USAGE,
                )?,
                idempotency_key: key.clone(),
                description: description.clone(),
            })
        } else {
            None
        };

        let request = FxRemeasurementRequest {
            period: period.clone(),
            record_unit,
            closing_rate_document: closing_oid,
            average_rate_document: average_oid,
            historical_rate_documents: historical_oids.clone(),
            entity: args.flag("--entity").map(str::to_string),
            known_at: Some(at),
            prior_retained_earnings_record: prior_re_rec,
            prior_retained_earnings_functional: prior_re_func,
            prior_cumulative_remeasurement_gain_credit: prior_cum_gain,
            retained_earnings_accounts,
            non_monetary_dates,
            historical_cost_dates,
            plan_entry,
        };
        let outcome = book.remeasure_fx_period(&request, &capability)??;
        captured = Some((outcome, by_vid, units));
        Ok(())
    })?;

    let (outcome, by_vid, units) =
        captured.ok_or_else(|| Fail::Internal("FX remeasurement outcome is missing".into()))?;
    let run = &outcome.run;
    let rec_code = registered_unit_code(run.record_unit, &units)?;
    let func_code = registered_unit_code(run.functional_unit, &units)?;
    let fmt_func = |mantissa| render_amount(Amount::new(run.functional_unit, mantissa), &units);

    let mut lines_json = Vec::with_capacity(run.lines.len());
    for line in &run.lines {
        lines_json.push(remeasurement_line_json(line, &by_vid, &units)?);
    }
    let entry_json = match (
        outcome.entry_proposal.as_ref(),
        outcome.entry_proposal_digest.as_ref(),
    ) {
        (Some(proposal), Some(digest)) => proposed_entry_json(proposal, digest, &by_vid, &units)?,
        _ => Json::Null,
    };

    let mut human = format!(
        "Temporal FX remeasurement for {} (period end {}, recorded through {})\n{} -> {} | certificate {} (verified={})\nPre-FX net income: {} | Delta remeasurement gain/loss (credit-positive): {} | Remeasured net income: {}\nCumulative remeasurement gain: prior {} -> ending {}\nRetained earnings: prior {} -> ending {}",
        run.period,
        run.period_end.render(),
        outcome.known_at.0,
        rec_code,
        func_code,
        hex(&run.certificate_digest),
        outcome.verified,
        fmt_func(run.pre_fx_net_income_functional)?,
        fmt_func(run.delta_remeasurement_gain_credit)?,
        fmt_func(run.remeasured_net_income_functional)?,
        fmt_func(run.prior_cumulative_remeasurement_gain_credit)?,
        fmt_func(run.cumulative_remeasurement_gain_credit)?,
        fmt_func(run.prior_retained_earnings_functional)?,
        fmt_func(run.ending_retained_earnings_functional)?,
    );
    if let Some(digest) = outcome.entry_proposal_digest.as_ref() {
        human.push_str(&format!(
            "\nTemporal remeasurement entry proposal {} (review only; nothing published)",
            hex(digest)
        ));
    }

    ctx.out.known_at(outcome.known_at);
    ctx.out.effective(format!("period:{}", run.period));
    ctx.out.event(
        "fx_remeasurement_computed",
        vec![
            ("period", s(&run.period)),
            ("period_end", s(run.period_end.render())),
            ("known_at", Json::Int(i128::from(outcome.known_at.0))),
            ("entity", outcome.entity.as_ref().map_or(Json::Null, s)),
            ("record_unit", s(&rec_code)),
            ("functional_unit", s(&func_code)),
            (
                "closing_rate_document",
                s(hex(&outcome.closing_rate_document.0)),
            ),
            (
                "average_rate_document",
                s(hex(&outcome.average_rate_document.0)),
            ),
            (
                "historical_rate_documents",
                Json::Arr(
                    outcome
                        .historical_rate_documents
                        .iter()
                        .map(|oid| s(hex(&oid.0)))
                        .collect(),
                ),
            ),
            ("lines", Json::Arr(lines_json)),
            (
                "prior_cumulative_remeasurement_gain_credit",
                s(fmt_func(run.prior_cumulative_remeasurement_gain_credit)?),
            ),
            (
                "cumulative_remeasurement_gain_credit",
                s(fmt_func(run.cumulative_remeasurement_gain_credit)?),
            ),
            (
                "delta_remeasurement_gain_credit",
                s(fmt_func(run.delta_remeasurement_gain_credit)?),
            ),
            (
                "pre_fx_net_income",
                s(fmt_func(run.pre_fx_net_income_functional)?),
            ),
            (
                "remeasured_net_income",
                s(fmt_func(run.remeasured_net_income_functional)?),
            ),
            (
                "prior_retained_earnings",
                s(fmt_func(run.prior_retained_earnings_functional)?),
            ),
            (
                "ending_retained_earnings",
                s(fmt_func(run.ending_retained_earnings_functional)?),
            ),
            ("certificate_digest", s(hex(&run.certificate_digest))),
            ("verified", Json::Bool(outcome.verified)),
            ("entry_proposal", entry_json),
        ],
        &human,
    );
    Ok(())
}
