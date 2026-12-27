//! `fa chart limit set|clear|show`: change an account's balance limit under
//! dual control, and read the limit and its history (plan §5.5,
//! `fa-r8zg.26`). A change always needs an independent approval, so `set` and
//! `clear` first print a review; the same command with `--review` records it.

use fa::SchemaControlReview;
use fa_journal::limit::{
    AccountLimitChangeRequest, AccountLimitChangeSpec, AccountLimitEvent, BalanceLimit,
    ExistingBreachFinding, LimitScope,
};
use fa_model::EntryClass;
use fa_money::{Amount, UnitId, UnitRegistry};
use fa_policy::Op;
use fgdb_types::{CommitSeq, VId};

use crate::args::{Args, nearest};
use crate::cli::{
    ApprovalNeed, Completion, Ctx, Fail, RetainedReview, admit_whole_book_read_class, hex,
    known_at_read_flag, render_amount, units_at_known_at, usage,
};
use crate::disposal::{approvals, emit_review, options, restore};
use crate::json::{Json, obj, s};

const REVIEW: &str = "fa chart limit set <code> --lower <amount>|none --upper <amount>|none [--scope lifetime|period] [--from-period <period>] --reason <why> --review-out <new-file>";
const RECORD: &str =
    "fa chart limit set|clear --review <file|hex|-> --digest <review_digest> --approval <vid>";
const SHOW: &str = "fa chart limit show <code> [--as-known-at HEAD|<seq>|<RFC3339>]";

pub(crate) fn limit_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let words: Vec<&str> = args.positional.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["chart", "limit", "show", code] => show(ctx, args, code),
        ["chart", "limit", action @ ("set" | "clear")] if args.flag("--review").is_some() => {
            record(ctx, args, action == &"clear")
        }
        ["chart", "limit", action @ ("set" | "clear"), code] => {
            review(ctx, args, code, action == &"clear")
        }
        _ => Err(usage(
            "chart limit needs show, set or clear and one account code",
            format!("{REVIEW}; {RECORD}; {SHOW}"),
        )),
    }
}

/// One account of the chart at `at`: its identity and single unit, if any.
fn account(
    book: &fa::Book,
    capability: &fa_policy::Capability,
    at: CommitSeq,
    code: &str,
) -> Result<(VId, Option<UnitId>), Fail> {
    let accounts = book.accounts_at(at, capability)??;
    if let Some(row) = accounts.iter().find(|row| row.code == code) {
        let unit = match row.unit_policy {
            fa_journal::UnitPolicy::Single(unit) => Some(unit),
            _ => None,
        };
        return Ok((row.vid, unit));
    }
    let codes: Vec<&str> = accounts.iter().map(|row| row.code.as_str()).collect();
    Err(usage(
        format!("no account `{code}` in the chart at sequence {}", at.0),
        nearest(code, &codes).map_or_else(
            || "fa chart list --json lists every code".to_string(),
            |near| format!("did you mean `{near}`? (fa chart list --json lists every code)"),
        ),
    ))
}

fn show(ctx: &mut Ctx<'_>, args: &Args, code: &str) -> Result<(), Fail> {
    options(args, &["--as-known-at"], &[], SHOW)?;
    let capability = ctx.capability(args, &["read"])?;
    let mut requested = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        let scope = book.read_scope(capability.holder(), &capability)??;
        let (at, _) = known_at_read_flag(args, book, out, &capability)?;
        scope.admit_whole_book(at)??;
        book.prepare_report_history(capability.holder(), &capability, at)??;
        requested = at;
        Ok(())
    })?;
    let at = match requested {
        Some(at) => at,
        None => book.head(&capability)??,
    };
    let (vid, unit) = account(&book, &capability, at, code)?;
    let history = book.account_limit_history(vid, Some(at), &capability)??;
    let units = units_at_known_at(&book, at);
    let changes = history
        .changes
        .iter()
        .map(|change| change_json(change, unit, &units))
        .collect::<Result<Vec<_>, _>>()?;
    let mut human = format!("{code}: {}", bounds_text(history.limit, unit, &units)?);
    for change in &history.changes {
        human.push_str(&format!(
            "\n  sequence {}: {} -> {}{} ({})",
            change.recorded_at.0,
            bounds_text(change.spec.old_limit, unit, &units)?,
            bounds_text(change.spec.new_limit, unit, &units)?,
            change
                .spec
                .effective_from_period
                .as_ref()
                .map_or_else(String::new, |period| format!(" from {period}")),
            change.spec.reason,
        ));
    }
    let limit = bounds_json(history.limit, unit, &units)?;
    ctx.out.at_prefix(&book, at);
    ctx.out.event(
        "account_limit",
        vec![
            ("account", s(code)),
            ("account_vid", s(format!("{:032x}", vid.0))),
            ("known_at", Json::Int(i128::from(at.0))),
            ("limit", limit),
            ("changes", Json::Arr(changes)),
        ],
        &human,
    );
    Ok(())
}

/// Prepare a change. The kernel judges it as it would at commit, so a change
/// the book refuses is refused before anyone signs it.
fn review(ctx: &mut Ctx<'_>, args: &Args, code: &str, clear: bool) -> Result<(), Fail> {
    let mut flags = vec![
        "--from-period",
        "--reason",
        "--key",
        "--description",
        "--evidence",
        "--review-out",
    ];
    let mut switches = vec!["--review-only"];
    if !clear {
        flags.extend(["--lower", "--upper", "--scope"]);
        switches.push("--allow-existing-breach");
    }
    options(args, &flags, &switches, REVIEW)?;
    if !args.switch("--review-only") && args.flag("--review-out").is_none() {
        return Err(usage(
            "a limit change needs an independent approval, so it starts as a review",
            format!(
                "add --review-out <new-file> (or --review-only), have the review approved, then: {RECORD}"
            ),
        ));
    }
    let reason = args
        .flag("--reason")
        .filter(|reason| !reason.trim().is_empty())
        .ok_or_else(|| usage("--reason says why the limit changes", REVIEW))?
        .to_string();
    let capability = ctx.capability(args, &["read", "schema_change"])?;
    let principal = ctx.principal(args);
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_whole_book_read_class(
            book,
            &capability,
            &[Op::SchemaChange],
            "changing an account's balance limit",
            Some(EntryClass::SCHEMA_CONTROL),
        )
    })?;
    let head = book.head(&capability)??;
    let (vid, unit) = account(&book, &capability, head, code)?;
    let history = book.account_limit_history(vid, Some(head), &capability)??;
    let old = history.limit;
    let new = if clear {
        None
    } else {
        Some(stated_limit(args, code, old, unit, &book.context().units)?)
    };
    let key = match args.flag("--key") {
        Some(key) => key.to_string(),
        // The same bounds mean something else once the side was corrected, so
        // a correction moves the key on as a limit change does.
        None => {
            let turned = book.chart_at(head, &capability)??.side_corrections(vid);
            format!(
                "account-limit:{code}:{}",
                history.changes.len() + 1 + turned as usize
            )
        }
    };
    let description = book.seal_text(args.flag("--description").unwrap_or(&reason))?;
    let evidence = crate::document::parse_evidence(&obj(Vec::new()), args, &mut book)?;
    let spec = AccountLimitChangeSpec {
        account: vid,
        old_limit: old,
        new_limit: new,
        effective_from_period: args.flag("--from-period").map(str::to_string),
        allow_existing_breach: args.switch("--allow-existing-breach"),
        reason,
    };
    let (proposal, seen) = book.review_account_limit_change(AccountLimitChangeRequest {
        spec: spec.clone(),
        principal,
        key: key.as_bytes(),
        description,
        evidence,
        approvals: Vec::new(),
        capability: capability.clone(),
    })??;
    let intent =
        SchemaControlReview::new(proposal).map_err(|error| Fail::Internal(error.to_string()))?;
    let units = &book.context().units;
    let amount = |mantissa| render_amount(Amount::new(seen.unit, mantissa), units);
    let summary = format!(
        "Limit of {code}: {} -> {}{}, not recorded yet\nBalance {}, holds out {}, holds in {}{}{}",
        bounds_text(old, unit, units)?,
        bounds_text(new, unit, units)?,
        spec.effective_from_period
            .as_ref()
            .map_or_else(String::new, |period| format!(" from {period}")),
        amount(seen.observed_net)?,
        amount(seen.observed_pending_out)?,
        amount(seen.observed_pending_in)?,
        seen.observed_period
            .as_ref()
            .map_or_else(String::new, |period| format!(" (in {period})")),
        if seen.existing_breaches.is_empty() {
            ""
        } else {
            "\nThe balance already breaks the new limit. Approving it accepts that; postings that make it worse stay refused."
        },
    );
    let fields = vec![
        ("account", s(code)),
        ("account_vid", s(format!("{:032x}", vid.0))),
        ("known_at", Json::Int(i128::from(seen.basis.0))),
        ("old", bounds_json(old, unit, units)?),
        ("new", bounds_json(new, unit, units)?),
        (
            "from_period",
            spec.effective_from_period.as_ref().map_or(Json::Null, s),
        ),
        ("reason", s(&spec.reason)),
        (
            "observed_period",
            seen.observed_period.as_ref().map_or(Json::Null, s),
        ),
        ("net", s(amount(seen.observed_net)?)),
        ("holds_out", s(amount(seen.observed_pending_out)?)),
        ("holds_in", s(amount(seen.observed_pending_in)?)),
        (
            "existing_breaches",
            breaches_json(&seen.existing_breaches, seen.unit, units)?,
        ),
    ];
    emit_review(
        &ctx.out,
        &ctx.files,
        args,
        &book,
        &intent,
        (
            "account_limit_review",
            &summary,
            &Completion {
                record: if clear {
                    "fa chart limit clear"
                } else {
                    "fa chart limit set"
                },
                options: "",
                approval: ApprovalNeed::Required,
            },
        ),
        fields,
    )
}

/// Record a reviewed change under the approvals its approvers gave.
fn record(ctx: &mut Ctx<'_>, args: &Args, clear: bool) -> Result<(), Fail> {
    options(args, &["--review", "--digest", "--approval"], &[], RECORD)?;
    let capability = ctx.capability(args, &["read", "schema_change"])?;
    let bound = ctx.authority().is_some();
    let mut restored = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_direct_write(&capability)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        admit_whole_book_read_class(
            book,
            &capability,
            &[Op::SchemaChange],
            "changing an account's balance limit",
            Some(EntryClass::SCHEMA_CONTROL),
        )?;
        restored = Some(restore::<SchemaControlReview>(
            &ctx.files, bound, args, book, "limit",
        )?);
        Ok(())
    })?;
    let intent =
        restored.ok_or_else(|| Fail::Internal("the restored limit review is missing".into()))?;
    let spec =
        fa::account_limit::reviewed_limit_change(intent.reviewed()).map_err(Fail::Refusal)?;
    if spec.new_limit.is_none() != clear {
        return Err(usage(
            if clear {
                "this review sets a limit; it does not clear one"
            } else {
                "this review clears the limit; it does not set one"
            },
            format!(
                "fa chart limit {} --review <file|hex|-> --digest <review_digest> --approval <vid>",
                if clear { "set" } else { "clear" }
            ),
        ));
    }
    let approvals = approvals(args, intent.reviewed(), RECORD)?;
    let recorded =
        book.change_account_limit(intent.reviewed().clone(), approvals, &capability)??;
    ctx.out
        .at_write(&book, recorded.event.recorded_at, recorded.already_recorded)?;
    let units = &book.context().units;
    let unit = Some(recorded.unit);
    ctx.out.event(
        "account_limit_recorded",
        vec![
            ("account", s(&recorded.account_code)),
            ("change", change_json(&recorded.event, unit, units)?),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
        ],
        &format!(
            "Limit of {}: {} -> {}{}, recorded at sequence {}{}",
            recorded.account_code,
            bounds_text(recorded.event.spec.old_limit, unit, units)?,
            bounds_text(recorded.event.spec.new_limit, unit, units)?,
            recorded
                .event
                .spec
                .effective_from_period
                .as_ref()
                .map_or_else(String::new, |period| format!(" from {period}")),
            recorded.event.recorded_at.0,
            if recorded.already_recorded {
                " (already recorded)"
            } else {
                ""
            }
        ),
    );
    Ok(())
}

/// The complete new limit. A bound the account has now must be restated or
/// dropped by name: leaving a flag out never removes a bound silently.
fn stated_limit(
    args: &Args,
    code: &str,
    old: Option<BalanceLimit>,
    unit: Option<UnitId>,
    units: &UnitRegistry,
) -> Result<BalanceLimit, Fail> {
    let Some(unit) = unit else {
        return Err(usage(
            format!("account `{code}` holds more than one unit; a balance limit needs one"),
            "limit an account whose chart row names a single unit",
        ));
    };
    let bound = |flag: &str, now: Option<i128>| -> Result<Option<i128>, Fail> {
        match (args.flag(flag), now) {
            (Some("none"), _) | (None, None) => Ok(None),
            (Some(text), _) => bound_amount(flag, text, unit, units).map(Some),
            (None, Some(now)) => {
                let now = render_amount(Amount::new(unit, now), units)?;
                Err(usage(
                    format!(
                        "`{code}` has a bound of {now} that this change does not mention ({flag})"
                    ),
                    format!("keep it with {flag} \"{now}\", or drop it with {flag} none"),
                ))
            }
        }
    };
    let lower = bound("--lower", old.and_then(|limit| limit.lower))?;
    let upper = bound("--upper", old.and_then(|limit| limit.upper))?;
    if lower.is_none() && upper.is_none() {
        return Err(usage(
            "a limit needs a lower or an upper bound",
            format!(
                "fa chart limit clear {code} --reason <why> --review-out <new-file> removes the limit"
            ),
        ));
    }
    let scope = match args.flag("--scope") {
        None => old.map_or(LimitScope::Lifetime, |limit| limit.scope),
        Some("lifetime") => LimitScope::Lifetime,
        Some("period") => LimitScope::Period,
        Some(other) => {
            return Err(usage(
                format!("--scope `{other}` is not a scope"),
                "--scope lifetime (the account's whole history) or --scope period (a cap per fiscal period)",
            ));
        }
    };
    Ok(BalanceLimit {
        lower,
        upper,
        scope,
    })
}

/// A bound in the account's unit and normal-balance sign, with or without the
/// unit code.
fn bound_amount(flag: &str, text: &str, unit: UnitId, units: &UnitRegistry) -> Result<i128, Fail> {
    let spec = units
        .get(unit)
        .map(|unit| format!("{}@v{}", unit.code, unit.version))
        .unwrap_or_default();
    let stated = if text.trim().contains(char::is_whitespace) {
        text.to_string()
    } else {
        format!("{text} {spec}")
    };
    let example = || format!("{flag} \"250.00\" (exact, in {spec}) or {flag} none");
    let amount = Amount::parse(&stated, units)
        .map_err(|error| usage(format!("{flag} `{text}`: {error}"), example()))?;
    if amount.unit != unit {
        return Err(usage(
            format!("{flag} `{text}` is not in the account's unit"),
            example(),
        ));
    }
    Ok(amount.mantissa)
}

fn scope_name(scope: LimitScope) -> &'static str {
    match scope {
        LimitScope::Lifetime => "lifetime",
        LimitScope::Period => "period",
    }
}

/// A limited account always holds one unit; a limit without one is corrupt.
fn limit_unit(unit: Option<UnitId>) -> Result<UnitId, Fail> {
    unit.ok_or_else(|| Fail::Internal("a limited account has no single unit".into()))
}

fn bound_json(bound: Option<i128>, unit: UnitId, units: &UnitRegistry) -> Result<Json, Fail> {
    bound.map_or(Ok(Json::Null), |mantissa| {
        render_amount(Amount::new(unit, mantissa), units).map(s)
    })
}

/// Shape `limit_bounds`, or null when the account has no limit.
fn bounds_json(
    limit: Option<BalanceLimit>,
    unit: Option<UnitId>,
    units: &UnitRegistry,
) -> Result<Json, Fail> {
    let Some(limit) = limit else {
        return Ok(Json::Null);
    };
    let unit = limit_unit(unit)?;
    Ok(obj(vec![
        ("lower", bound_json(limit.lower, unit, units)?),
        ("upper", bound_json(limit.upper, unit, units)?),
        ("scope", s(scope_name(limit.scope))),
    ]))
}

fn bounds_text(
    limit: Option<BalanceLimit>,
    unit: Option<UnitId>,
    units: &UnitRegistry,
) -> Result<String, Fail> {
    let Some(limit) = limit else {
        return Ok("no limit".into());
    };
    let unit = limit_unit(unit)?;
    let mut text = Vec::new();
    if let Some(lower) = limit.lower {
        text.push(format!(
            "at least {}",
            render_amount(Amount::new(unit, lower), units)?
        ));
    }
    if let Some(upper) = limit.upper {
        text.push(format!(
            "at most {}",
            render_amount(Amount::new(unit, upper), units)?
        ));
    }
    let mut text = text.join(", ");
    if limit.scope == LimitScope::Period {
        text.push_str(" per period");
    }
    Ok(text)
}

/// Shape `[limit_breach]`.
fn breaches_json(
    breaches: &[ExistingBreachFinding],
    unit: UnitId,
    units: &UnitRegistry,
) -> Result<Json, Fail> {
    let amount = |mantissa| render_amount(Amount::new(unit, mantissa), units).map(s);
    breaches
        .iter()
        .map(|breach| {
            Ok(obj(vec![
                ("period", breach.period.as_ref().map_or(Json::Null, s)),
                ("net", amount(breach.net)?),
                ("holds_out", amount(breach.pending_out)?),
                ("holds_in", amount(breach.pending_in)?),
                (
                    "breached_lower",
                    bound_json(breach.breached_lower, unit, units)?,
                ),
                (
                    "breached_upper",
                    bound_json(breach.breached_upper, unit, units)?,
                ),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()
        .map(Json::Arr)
}

/// Shape `account_limit_change`: one journaled change with what the kernel
/// saw when it recorded it.
pub(crate) fn change_json(
    change: &AccountLimitEvent,
    unit: Option<UnitId>,
    units: &UnitRegistry,
) -> Result<Json, Fail> {
    let unit = limit_unit(unit)?;
    let amount = |mantissa| render_amount(Amount::new(unit, mantissa), units).map(s);
    Ok(obj(vec![
        ("control_entry", s(format!("{:032x}", change.entry.vid.0))),
        ("entry_digest", s(hex(&change.entry.entry_digest))),
        ("recorded_at", Json::Int(i128::from(change.recorded_at.0))),
        (
            "old",
            bounds_json(change.spec.old_limit, Some(unit), units)?,
        ),
        (
            "new",
            bounds_json(change.spec.new_limit, Some(unit), units)?,
        ),
        (
            "from_period",
            change
                .spec
                .effective_from_period
                .as_ref()
                .map_or(Json::Null, s),
        ),
        ("reason", s(&change.spec.reason)),
        ("principal", s(format!("{:032x}", change.principal.0))),
        (
            "approvers",
            Json::Arr(
                change
                    .approvers
                    .iter()
                    .map(|vid| s(format!("{:032x}", vid.0)))
                    .collect(),
            ),
        ),
        ("net", amount(change.observed_net)?),
        ("holds_out", amount(change.observed_pending_out)?),
        ("holds_in", amount(change.observed_pending_in)?),
        (
            "existing_breaches",
            breaches_json(&change.existing_breaches, unit, units)?,
        ),
    ]))
}
