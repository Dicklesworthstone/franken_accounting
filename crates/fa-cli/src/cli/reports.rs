//! Trial balance, open items, GL scope/presentation, fiscal selection,
//! and document rendering helpers (extracted from `cli.rs`, `fa-r8zg.5`).

use fa::book::{Book, BookError};
use fa::{
    ReportOutput, ReportSelection, RollForwardRequest, SummaryRequest, SummaryScope,
    TrialBalanceSelection,
};
use fa_journal::{Capability, Refusal, exit};
use fa_model::{AccountType, Id128, account_vid};
use fa_money::{Amount, Side};
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::json::{Json, obj, s};
use crate::notary;

use super::bound_admission::stray_word;
use super::{
    BookRef, Ctx, Fail, Files, Out, ReadSource, admit_whole_book_read, hex, ledger_text,
    parse_digest, registered_unit_code, registered_unit_spelling, render_amount,
    render_scoped_trial_balance, render_trial_balance_with_conversions, units_at_known_at,
    units_named, usage, write_new_output_file,
};

/// The envelope's effective selector for a period selection (plan §4.8).
pub(crate) fn periods_selector(periods: &[String]) -> String {
    match periods {
        [] => "all".to_string(),
        [one] => format!("period:{one}"),
        many => format!("periods:{}", many.join(",")),
    }
}

pub(crate) fn time_selection_json(time: &fa::InstantSelection) -> Json {
    let resolution = &time.resolution;
    let tick = |tick: &fa_time::TimeObservation, entry: VId| {
        obj(vec![
            ("entry", s(format!("{:032x}", entry.0))),
            ("recorded_at", Json::Int(i128::from(tick.recorded_at))),
            (
                "observed_utc_ns",
                Json::Int(i128::from(tick.observed_utc_ns)),
            ),
            ("source", Json::Int(i128::from(tick.source))),
            ("monotonic_ok", Json::Bool(tick.monotonic_ok)),
        ])
    };
    obj(vec![
        (
            "requested_instant",
            s(fa_time::UtcInstant::from_unix_ns(resolution.requested_utc_ns).to_string()),
        ),
        (
            "requested_utc_ns",
            Json::Int(i128::from(resolution.requested_utc_ns)),
        ),
        ("frontier", Json::Int(i128::from(resolution.frontier))),
        (
            "resolved_seq",
            Json::Int(i128::from(resolution.resolved_seq)),
        ),
        ("precision", s(resolution.precision_grade())),
        ("source_grade", s(resolution.source_grade())),
        ("lower", tick(&resolution.lower, time.lower_entry)),
        (
            "upper",
            resolution
                .upper
                .as_ref()
                .zip(time.upper_entry)
                .map_or(Json::Null, |(observation, entry)| tick(observation, entry)),
        ),
    ])
}

/// Parse and resolve a known-at selector. An instant records its evidence
/// beside the resolved sequence; missing evidence is never a HEAD fallback.
pub(crate) fn known_at_flag(
    args: &Args,
    book: &Book,
    out: &Out,
    capability: &Capability,
) -> Result<(Option<CommitSeq>, Option<u64>), Fail> {
    let (sequence, time) = known_at_selection(args, book, capability)?;
    if let Some(time) = &time {
        out.time_selection(Some(time));
    }
    Ok((sequence, time.map(|time| time.resolution.requested_utc_ns)))
}

/// Retain the full clock evidence for a report that also serializes its inputs.
pub(crate) fn known_at_selection(
    args: &Args,
    book: &Book,
    capability: &Capability,
) -> Result<(Option<CommitSeq>, Option<fa::InstantSelection>), Fail> {
    let flag = if args.flag("--known-at").is_some() {
        "--known-at"
    } else {
        "--as-known-at"
    };
    if args.flag_all("--as-known-at").len() + args.flag_all("--known-at").len() > 1 {
        return Err(usage(
            format!("{flag} may be supplied only once; --known-at and --as-known-at are aliases"),
            format!("{flag} HEAD, <u64 commit sequence>, or <RFC3339 instant>"),
        ));
    }
    match args.flag(flag) {
        None | Some("HEAD") => Ok((None, None)),
        Some(value) if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
            let sequence = value.parse::<u64>().map_err(|_| {
                usage(
                    format!("{flag} commit sequence exceeds u64"),
                    format!("{flag} HEAD or an existing unsigned commit sequence"),
                )
            })?;
            Ok((Some(CommitSeq(sequence)), None))
        }
        Some(value) => {
            let instant = fa_time::UtcInstant::parse(value).map_err(|error| {
                usage(
                    format!("invalid {flag} selector: {error}"),
                    format!("{flag} HEAD, <u64 commit sequence>, or 2026-03-15T00:00:00Z"),
                )
            })?;
            let time = book.resolve_known_at_instant(capability, instant.unix_ns())??;
            Ok((Some(CommitSeq(time.resolution.resolved_seq)), Some(time)))
        }
    }
}

pub(crate) struct FiscalSelection {
    pub request: fa::fiscal_audit::FiscalRequest,
    expected: Option<[u8; 32]>,
}

impl FiscalSelection {
    /// Parse before opening a book. An instant, HEAD or a second selector
    /// cannot silently change the population under review.
    pub(crate) fn parse(args: &Args, pin: &str) -> Result<Option<Self>, Fail> {
        let fix = format!(
            "--period FY2025 {pin} <seq> [--engagement <code>] [--expect-chain <digest>] [--expect-population <digest>]"
        );
        let Some(period) = args.flag("--period") else {
            if args.flag("--engagement").is_some()
                || args.flag("--expect-population").is_some()
                || args.flag("--expect-chain").is_some()
            {
                return Err(usage("a fiscal population needs --period", &fix));
            }
            return Ok(None);
        };
        if [
            "--period",
            "--engagement",
            "--expect-chain",
            "--expect-population",
            pin,
            "--budget",
        ]
        .iter()
        .any(|flag| args.flag_all(flag).len() > 1)
            || [
                "--effective-through",
                "--as-of",
                "--as-known-at",
                "--known-at",
            ]
            .iter()
            .any(|flag| *flag != pin && args.flag(flag).is_some())
        {
            return Err(usage("conflicting fiscal selectors", &fix));
        }
        let year = period
            .strip_prefix("FY")
            .filter(|y| y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|y| y.parse().ok())
            .ok_or_else(|| usage("expected a fiscal year such as FY2025", &fix))?;
        let known_at = args
            .flag(pin)
            .filter(|p| p.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|p| p.parse().ok())
            .filter(|seq| *seq > 0)
            .map(CommitSeq)
            .ok_or_else(|| {
                usage(
                    "a fiscal population needs a positive recorded sequence",
                    &fix,
                )
            })?;
        let engagement = args.flag("--engagement").map(str::to_owned);
        if engagement.as_ref().is_some_and(|name| {
            name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        }) {
            return Err(usage("expected a single engagement code", &fix));
        }
        let expected = args
            .flag("--expect-population")
            .map(|value| parse_digest(value, "--expect-population"))
            .transpose()?;
        Ok(Some(Self {
            request: fa::fiscal_audit::FiscalRequest {
                year,
                known_at,
                engagement,
                expected_chain: args
                    .flag("--expect-chain")
                    .map(|value| parse_digest(value, "--expect-chain"))
                    .transpose()?,
            },
            expected,
        }))
    }

    pub(crate) fn emit(
        &self,
        out: &Out,
        scope: &fa::fiscal_audit::FiscalScope,
        population: &fa::fiscal_audit::FiscalPopulation,
    ) -> Result<(), Fail> {
        if self
            .expected
            .is_some_and(|digest| digest != population.population_digest)
        {
            return Err(Refusal::new(
                fa::fiscal_audit::code::FISCAL_REPLAY_MISMATCH,
                exit::REFUSAL,
                "the fiscal population does not match the reviewed digest",
                "plan §15.6",
                "replay the original book, firm, engagement, year, sequence and selection",
            )
            .into());
        }
        let period = format!("FY{:04}", scope.request.year);
        out.effective(format!("period:{period}"));
        out.event(
            "audit_scope",
            vec![
                ("period", s(&period)),
                ("known_at", Json::Int(i128::from(scope.request.known_at.0))),
                ("book_id", s(hex(&scope.book.0))),
                ("branch", s("trunk")),
                ("principal", s(format!("{:032x}", scope.principal.0))),
                (
                    "engagement",
                    scope.request.engagement.as_deref().map_or(Json::Null, s),
                ),
                (
                    "engagement_digest",
                    scope.engagement_digest.map_or(Json::Null, |d| s(hex(&d))),
                ),
                ("calendar", s(&scope.calendar)),
                ("calendar_digest", s(hex(&scope.calendar_digest))),
                ("periods", Json::Arr(scope.periods.iter().map(s).collect())),
                ("effective_from", s(scope.from.render())),
                ("effective_through", s(scope.through.render())),
                ("journal_digest", s(hex(&scope.journal_digest))),
                (
                    "substrate_chain_commitment",
                    s(hex(&scope.substrate_chain_commitment)),
                ),
                ("scope_digest", s(hex(&scope.scope_digest))),
                ("selection", s(&population.selection)),
                ("population_count", Json::Int(population.count as i128)),
                ("population_digest", s(hex(&population.population_digest))),
                ("result_digest", s(hex(&population.result_digest))),
            ],
            &format!(
                "{period} {} through {} at {} — {} {} — {}",
                scope.from,
                scope.through,
                scope.request.known_at.0,
                population.count,
                population.selection,
                hex(&population.population_digest)
            ),
        );
        Ok(())
    }
}

/// Resolve an authorized read's recorded coordinate. Resolving an instant
/// currently reads TimeEvidence at the head, so scoped tokens must use an
/// explicit sequence until that lookup itself has a bounded read API.
pub(crate) fn known_at_read_flag(
    args: &Args,
    book: &Book,
    out: &Out,
    capability: &Capability,
) -> Result<(Option<CommitSeq>, Option<u64>), Fail> {
    if let Some(value) = args
        .flag("--known-at")
        .or_else(|| args.flag("--as-known-at"))
        && value != "HEAD"
        && !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        admit_whole_book_read(book, capability, &[], "resolving a known-at instant")?;
    }
    known_at_flag(args, book, out, capability)
}

/// Refuse an explicit `known_at` beyond the pre-`AccessEvent` book head,
/// matching `fa::subledger::admitted_at`'s `STRUCTURE` refusal (`exit 2`).
/// Call only after capability admission so an unauthorized caller never
/// observes `book.head()`.
pub(crate) fn reject_future_whole_book_prefix(
    book: &impl super::ReadSource,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Result<(), Fail> {
    if let Some(seq) = known_at
        && let super::RecordedSeqCheck::BeyondHead(head) =
            super::check_recorded_seq_not_future(book, capability, seq)?
    {
        let msg = match head {
            Some(head) => format!("known-at {} is beyond the book head {}", seq.0, head.0),
            None => format!("known-at {} is beyond the book head", seq.0),
        };
        return Err(Fail::Refusal(fa_journal::Refusal::new(
            fa_journal::refusal::code::STRUCTURE,
            fa_journal::exit::USAGE,
            msg,
            "plan §7.5 (recorded/effective report coordinates)",
            "select a retained known-at frontier at or before the book head",
        )));
    }
    Ok(())
}

/// Refuse an explicit `known_at` beyond the pre-`AccessEvent` book head for
/// functional-currency reports and register verification, matching
/// `prepare_functional_report`'s `STATEMENT_INVALID` refusal (`exit 3`).
pub(crate) fn reject_future_functional_prefix(
    book: &impl super::ReadSource,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Result<(), Fail> {
    if let Some(seq) = known_at
        && let super::RecordedSeqCheck::BeyondHead(head) =
            super::check_recorded_seq_not_future(book, capability, seq)?
    {
        let msg = match head {
            Some(head) => format!(
                "functional report known-at {} is beyond book head {}",
                seq.0, head.0
            ),
            None => format!("functional report known-at {} is beyond book head", seq.0),
        };
        return Err(Fail::Refusal(fa_journal::Refusal::new(
            fa::statements::STATEMENT_INVALID,
            fa_journal::exit::REFUSAL,
            msg,
            "plan §12.1 / FA-INV-04 mapping-partition (exact statement over the journal)",
            "select balance-sheet or income-statement with an existing period; correct the named mapping or input and recompute from the journal without adding a balancing entry",
        )));
    }
    Ok(())
}

const TB_VIEW_EXAMPLE: &str = "fa tb --period FY2026-P03 --as-originally-reported | --as-issued-to <audience> | --as-reported-in C:<oid>";

pub(crate) fn selected_periods(
    args: &Args,
    book: &impl super::ReadSource,
    capability: &Capability,
) -> Result<Vec<String>, Fail> {
    selected_periods_with(args, |year| {
        Ok(book
            .read_scope(capability.holder(), capability)??
            .periods()??
            .into_iter()
            .filter(|period| period.fiscal_year == year)
            .map(|period| period.code)
            .collect())
    })
}

pub(crate) fn selected_periods_at(
    args: &Args,
    book: &mut BookRef<'_>,
    principal: VId,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Result<Vec<String>, Fail> {
    selected_periods_with(args, |year| {
        let definitions = book
            .context()
            .calendar
            .periods_for_year(year)
            .map_err(|error| {
                usage(
                    format!("cannot resolve fiscal year {year}: {error}"),
                    "select a valid fiscal year",
                )
            })?;
        let codes: Vec<_> = definitions
            .iter()
            .map(|period| period.code.as_str())
            .collect();
        let scope = book.read_scope(principal, capability)??;
        // Admit the complete requested year before looking up which slots
        // had actually been declared at the selected prefix.
        let at = scope.admit_periods(&codes, known_at)??;
        if known_at.is_some() && scope.admit_whole_book(Some(at))?.is_ok() {
            book.prepare_report_history(principal, capability, Some(at))??;
        }
        let scope = book.read_scope(principal, capability)??;
        let mut declared = Vec::new();
        for code in codes {
            if scope.period_at(code, Some(at))??.is_some() {
                declared.push(code.to_string());
            }
        }
        Ok(declared)
    })
}

fn selected_periods_with(
    args: &Args,
    expand_year: impl FnOnce(i32) -> Result<Vec<String>, Fail>,
) -> Result<Vec<String>, Fail> {
    if args.flag_all("--fiscal-year").len() > 1
        || (args.flag("--fiscal-year").is_some() && args.flag("--period").is_some())
    {
        return Err(usage(
            "select repeated --period values or one --fiscal-year, not both",
            "--period FY2026-P03 (repeatable) or --fiscal-year 2026",
        ));
    }
    let mut periods: Vec<String> = args
        .flag_all("--period")
        .iter()
        .map(|p| (*p).to_string())
        .collect();
    if let Some(fy) = args.flag("--fiscal-year") {
        let fy: i32 = fy
            .parse()
            .map_err(|_| usage("--fiscal-year must be a year", "--fiscal-year 2026"))?;
        periods.extend(expand_year(fy)?);
    }
    if periods.is_empty() {
        return Err(usage(
            "no periods selected",
            "--period FY2026-P03 (repeatable) or --fiscal-year 2026",
        ));
    }
    periods.sort();
    periods.dedup();
    Ok(periods)
}

/// An account's net movement, debits minus credits, in checked arithmetic.
/// Both are journal folds, so a result outside the exact amount range is a
/// foundation defect in the fold (exit 5), never a value to wrap or saturate.
pub(super) fn tb_net(code: &str, debits: i128, credits: i128) -> Result<i128, Fail> {
    debits.checked_sub(credits).ok_or_else(|| {
        Fail::Internal(format!(
            "account {code}: debits {debits} minus credits {credits} is outside the exact amount range; nothing was written, and `fa doctor --json` checks the book and its derived state"
        ))
    })
}

/// Admit current whole-book Read, Produce and direct-write authority before a
/// certifying command observes book metadata or writes any host output.
pub(crate) fn admit_direct_certification(
    book: &Book,
    capability: &Capability,
    purpose: &str,
) -> Result<(), Fail> {
    book.read_scope(capability.holder(), capability)??;
    fa_policy::require(capability, fa_policy::Op::Produce, purpose)
        .and_then(|()| fa_policy::admit_direct_write(capability))
        .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))
}

/// Complete report families admit their native input closure before loading
/// history, including Produce when their existing retention contract needs it.
pub(crate) fn prepare_certificate_history(
    book: &mut Book,
    capability: &Capability,
    additional_ops: &[fa_policy::Op],
    known_at: Option<CommitSeq>,
) -> Result<(), Fail> {
    if additional_ops.contains(&fa_policy::Op::Produce) {
        admit_direct_certification(book, capability, "certifying and retaining a report")?;
    }
    admit_whole_book_read(
        book,
        capability,
        additional_ops,
        "certifying and retaining a report",
    )?;
    book.prepare_report_history(capability.holder(), capability, known_at)??;
    Ok(())
}

/// Preparing native report history requires Read; retaining a resulting
/// certificate separately requires Produce.
/// Full history can be loaded only by a current whole-book reader. A scoped
/// caller keeps the existing evaluation path without loading additional data;
/// this adapter does not manufacture a scoped native-history capability.
pub(crate) fn prepare_native_certificate_history(
    book: &mut Book,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Result<(), Fail> {
    fa_policy::admit_read(capability, capability.holder(), book.context().book_id)
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.admit_current(capability)??;
    if fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None).is_ok() {
        book.prepare_report_history(capability.holder(), capability, known_at)??;
    }
    Ok(())
}

pub(crate) fn tb_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    // A dimension-filtered report is its own literal fold
    // (fa-ficc); it refuses the flags of every other mode.
    if args.flag("--dimension").is_some() {
        return crate::dimension::tb(ctx, args);
    }
    const RENDER_EXAMPLE: &str = "fa tb --period FY2026-P03 --render pdf --out trial-balance.pdf";
    let render = render_request(args, RENDER_EXAMPLE)?;
    if render.is_some()
        && (args.switch("--summary")
            || args.switch("--functional")
            || args.flag("--branch").is_some())
    {
        return Err(usage(
            "--render renders a trunk trial balance of native leaf accounts; it does not combine with --summary, --functional or --branch",
            RENDER_EXAMPLE,
        ));
    }
    if args.switch("--functional") {
        return crate::fx::functional_tb(ctx, args);
    }
    if args.positional.len() != 1 {
        let year = |word: &str| word.len() == 4 && word.bytes().all(|byte| byte.is_ascii_digit());
        let window = ["--period", "--fiscal-year", "--as-of"];
        let flag = match args.positional.get(1) {
            _ if window.iter().any(|flag| args.flag(flag).is_some()) => None,
            Some(word) if year(word) => Some("--fiscal-year"),
            Some(word) if DateDay::parse(word).is_ok() => Some("--as-of"),
            _ => Some("--period"),
        };
        return Err(stray_word(
            args,
            1,
            "trial-balance",
            flag,
            "",
            "fa tb --help",
        ));
    }
    if args.flag_all("--as-of").len() > 1 {
        return Err(usage("--as-of may be supplied only once", "fa tb --help"));
    }
    if args.flag_all("--certificate-out").len() > 1 {
        return Err(usage(
            "--certificate-out may be supplied only once",
            "fa tb --help",
        ));
    }
    if !args.flag_all("--root").is_empty() && !args.switch("--summary") {
        return Err(usage(
            "--root requires --summary",
            "fa tb --period <code> --summary --root <code> --json",
        ));
    }
    let view = crate::issuance::reported_view(args, TB_VIEW_EXAMPLE)?;
    let as_of_day = if let Some(date) = args.flag("--as-of") {
        if args.flag("--period").is_some()
            || args.flag("--fiscal-year").is_some()
            || args.switch("--activity")
        {
            return Err(usage(
                "--as-of cannot be combined with --period, --fiscal-year or --activity",
                "fa tb --as-of 2026-03-15 --book <dir>",
            ));
        }
        Some(DateDay::parse(date).map_err(|e| {
            usage(
                format!("{e}; --as-of requires a civil date; instant selectors are unsupported"),
                "--as-of YYYY-MM-DD",
            )
        })?)
    } else {
        if args.flag_all("--fiscal-year").len() > 1
            || (args.flag("--fiscal-year").is_some() && args.flag("--period").is_some())
        {
            return Err(usage(
                "select repeated --period values or one --fiscal-year, not both",
                "--period FY2026-P03 (repeatable) or --fiscal-year 2026",
            ));
        }
        if let Some(fy) = args.flag("--fiscal-year")
            && fy.parse::<i32>().is_err()
        {
            return Err(usage("--fiscal-year must be a year", "--fiscal-year 2026"));
        }
        if args.flag("--fiscal-year").is_none() && args.flag_all("--period").is_empty() {
            let _ = ctx.books.locate(args)?;
            return Err(usage(
                "no periods selected",
                "--period FY2026-P03 (repeatable) or --fiscal-year 2026",
            ));
        }
        None
    };
    let who = ctx.principal(args);
    let retain_certificate = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let summary_cap = if args.switch("--summary") {
        let ops: &[&str] = if retain_certificate {
            &["read", "produce"]
        } else {
            &["read"]
        };
        Some(ctx.capability(args, ops)?)
    } else {
        None
    };
    let certify_cap = if !args.switch("--summary") && retain_certificate {
        Some(ctx.capability(args, &["read", "produce"])?)
    } else {
        None
    };
    // A native trial balance, plain or certified, is read under the
    // session's capability: admitted before the book is observed, and its
    // selection judged against the scope caveats before any query is
    // constructed (doctrine 8, fa-0x0); a caveat refuses, never filters. A
    // head read also loads its register window under it (fa-715).
    let read_cap = match &certify_cap {
        Some(capability) => capability.clone(),
        None => ctx.capability(args, &["read"])?,
    };
    let out = &ctx.out;
    let is_scenario_branch = args
        .flag("--branch")
        .is_some_and(|branch| branch != "trunk");
    // Account-subtree capabilities serve certified and uncertified period
    // activity over their projected account reach without loading unrelated
    // entries (plan §14.2, FA-INV-10.whole-entry, bead fa-0x0.1). Stock reads,
    // summaries, branches, restatement views, and document renders keep their
    // existing whole-book fail-closed gates.
    if read_cap.accounts().is_some()
        && args.switch("--activity")
        && !args.switch("--summary")
        && !is_scenario_branch
        && view.is_none()
        && render.is_none()
        && as_of_day.is_none()
    {
        if read_cap.entities().is_some() {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::denial::Denial::OutOfScope {
                    caveat: "entities",
                    value: "account-subtree period activity does not project legal-entity scope; refused before observation".into(),
                },
            )));
        }
        if read_cap.dimensions().is_some() {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::denial::Denial::OutOfScope {
                    caveat: "dimensions",
                    value: "account-subtree period activity does not project dimension scope; refused before observation".into(),
                },
            )));
        }
        return tb_scoped_activity_cmd(ctx, args, who, &read_cap, certify_cap.as_ref());
    }
    let mut resolved_coordinate = None;
    // A trial balance stamps its admitted report prefix. Opening at HEAD
    // would expose that frontier in refusals and discard resolved TimeEvidence.
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        if let Some(capability) = summary_cap.as_ref() {
            // A summary retains the whole underlying leaf fold even when
            // --root selects fewer displayed groups. Certification and branch
            // materialization require current whole-book reach.
            if retain_certificate {
                admit_direct_certification(
                    book,
                    capability,
                    "certifying and retaining a summary trial balance",
                )?;
            } else {
                book.read_scope(who, capability)??;
            }
            let known_at = if retain_certificate || is_scenario_branch {
                None
            } else {
                let coordinate = known_at_read_flag(args, book, out, capability)?;
                resolved_coordinate = Some(coordinate);
                coordinate.0
            };
            book.prepare_report_history(who, capability, known_at)??;
        } else if let Some(capability) = certify_cap.as_ref() {
            admit_direct_certification(
                book,
                capability,
                "certifying and retaining a trial balance",
            )?;
            if !is_scenario_branch {
                let coordinate = known_at_read_flag(args, book, out, capability)?;
                resolved_coordinate = Some(coordinate);
            }
            prepare_native_certificate_history(book, capability, None)?;
        } else {
            let scope = book.read_scope(who, &read_cap)??;
            if !is_scenario_branch {
                let coordinate = known_at_read_flag(args, book, out, &read_cap)?;
                if let Some(day) = as_of_day {
                    scope.admit_as_of(day, coordinate.0)??;
                } else if let Some(fy) = args.flag("--fiscal-year") {
                    let year: i32 = fy
                        .parse()
                        .map_err(|_| usage("--fiscal-year must be a year", "--fiscal-year 2026"))?;
                    let definitions =
                        book.context()
                            .calendar
                            .periods_for_year(year)
                            .map_err(|error| {
                                usage(
                                    format!("cannot resolve fiscal year {year}: {error}"),
                                    "select a valid fiscal year",
                                )
                            })?;
                    let codes: Vec<String> = definitions.into_iter().map(|p| p.code).collect();
                    let selection = if args.switch("--activity") {
                        TrialBalanceSelection::Activity(codes)
                    } else {
                        TrialBalanceSelection::Periods(codes)
                    };
                    scope.admit_report(&selection.into(), coordinate.0)??;
                } else {
                    let mut periods: Vec<String> = args
                        .flag_all("--period")
                        .iter()
                        .map(|p| (*p).to_string())
                        .collect();
                    periods.sort();
                    periods.dedup();
                    let selection = if args.switch("--activity") {
                        TrialBalanceSelection::Activity(periods)
                    } else {
                        TrialBalanceSelection::Periods(periods)
                    };
                    scope.admit_report(&selection.into(), coordinate.0)??;
                }
                resolved_coordinate = Some(coordinate);
            }
        }
        Ok(())
    })?;
    let (mut known_at, requested_utc_ns) = match resolved_coordinate {
        Some(coordinate) => coordinate,
        None => known_at_read_flag(args, &book, out, &read_cap)?,
    };
    if let Some(seq) = known_at {
        out.at_prefix(&book, seq);
    }
    let selection = if let Some(day) = as_of_day {
        TrialBalanceSelection::AsOf(day)
    } else {
        let periods = selected_periods_at(args, &mut book, who, &read_cap, known_at)?;
        if args.switch("--activity") {
            TrialBalanceSelection::Activity(periods)
        } else {
            TrialBalanceSelection::Periods(periods)
        }
    };
    // Plan §7.4: a restatement view pins the period's known-at: as
    // originally reported (its first StatementIssuance, else its first Lock;
    // never HEAD, never a Close), as issued to an audience, or as reported in
    // a retained statement certificate.
    if let Some(view) = &view {
        let period = match &selection {
            TrialBalanceSelection::Periods(periods) | TrialBalanceSelection::Activity(periods)
                if periods.len() == 1 =>
            {
                periods[0].clone()
            }
            _ => {
                return Err(usage(
                    "a restatement view reads one period as it was reported; select exactly one --period",
                    TB_VIEW_EXAMPLE,
                ));
            }
        };
        // The period's scope is judged before its issuances, transitions or
        // certificate are read; the pinned coordinate is judged again before
        // the fold.
        book.read_scope(who, &read_cap)??
            .admit_report(&selection.clone().into(), known_at)??;
        known_at = Some(crate::issuance::reported_known_at(
            &book, &read_cap, view, &period,
        )?);
    }
    if let Some(capability) = summary_cap {
        book.prepare_report_history(who, &capability, known_at)??;
        if retain_certificate && requested_utc_ns.is_some() {
            if let Some(at) = known_at {
                // The selector is admitted. Keep its evidence beside the
                // sequence the caller can use to request a certificate.
                out.at_prefix(&book, at);
            }
            return Err(usage(
                "summary certificates bind a recorded sequence; instant-resolution evidence is not part of this certificate format",
                format!(
                    "use --as-known-at {} to certify this resolved summary",
                    known_at.map_or(0, |seq| seq.0)
                ),
            ));
        }
        let roots: Vec<VId> = args
            .flag_all("--root")
            .into_iter()
            .flat_map(|r| r.split(','))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|code| account_vid(book.context().book_id, code))
            .collect();
        let scope = if roots.is_empty() {
            SummaryScope::AllRoots
        } else {
            SummaryScope::Selected(roots)
        };
        let request = SummaryRequest {
            selection: selection.clone(),
            scope,
            known_at,
        };
        if retain_certificate {
            let certified = book.certify_summary_trial_balance(who, &capability, &request)??;
            out.at_prefix(&book, certified.report.source.known_at);
            let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
            let (bytes, retained) = notary::retain_report_artifact(
                &mut book,
                &ctx.files,
                args,
                &artifact,
                &capability,
            )?;
            let digest = hex(artifact.digest());
            render_summary_trial_balance(out, &book, &certified.report, &selection, Some(&digest))?;
            notary::emit_report_artifact(
                out,
                args,
                &artifact,
                "fa:summary-trial-balance:v1",
                &bytes,
                &retained,
            );
            return Ok(());
        }
        let summary = book.summary_trial_balance(who, &capability, &request)??;
        out.at_prefix(&book, summary.source.known_at);
        return render_summary_trial_balance(out, &book, &summary, &selection, None);
    }
    let admitted_at = book
        .read_scope(who, &read_cap)??
        .admit_report(&selection.clone().into(), known_at)??;
    out.at_prefix(&book, admitted_at);
    let (mut tb, certificate, served) = if let Some(capability) = certify_cap.as_ref() {
        book.prepare_native_certificate_history(capability, known_at)?;
        let certified = match requested_utc_ns {
            Some(instant) => {
                book.certify_trial_balance_at_instant(capability, selection.clone(), instant)??
            }
            None => book.certify_trial_balance(capability, selection.clone(), known_at)??,
        };
        out.time_selection(certified.certificate.time_selection.as_ref());
        (certified.report, Some(certified.certificate), None)
    } else {
        // An admitted read is answered from maintained registers plus the
        // exact tail when they can serve its selected prefix, and says how
        // it was served (fa-715, plan §17). Loading the head window is only
        // preparation; historical reads use their own retained state.
        // Every read below rechecks its admitted scope before inspecting the
        // register window and reports its actual maintained or literal basis.
        let preparation_refusal = if known_at.is_none() {
            match &selection {
                TrialBalanceSelection::AsOf(day) => {
                    book.prepare_as_of_head_read(who, &read_cap, *day)?
                }
                _ => book.prepare_head_reads(who, &read_cap)?,
            }
            .err()
        } else {
            None
        };
        let scope = book.read_scope(who, &read_cap)??;
        let (report, served) = match &selection {
            TrialBalanceSelection::AsOf(day) => {
                scope.balance_as_of_served(*day, Some(admitted_at))??
            }
            TrialBalanceSelection::Periods(periods) => {
                scope.trial_balance_served_at(periods, Some(admitted_at))??
            }
            TrialBalanceSelection::Activity(periods) => {
                scope.period_activity_served_at(periods, Some(admitted_at))??
            }
        };
        let served = match (served, preparation_refusal) {
            (fa_registers::Served::Literal(_), Some(refusal)) => {
                fa_registers::Served::Literal(format!(
                    "this capability cannot load the register window ({}: {}); the read folds the journal",
                    refusal.code, refusal.message
                ))
            }
            (served, _) => served,
        };
        (report, None, Some(served))
    };
    let (render_units, unit_conversions) = if !is_scenario_branch {
        let state = book.unit_evolution_state_at(who, &read_cap, Some(tb.known_at))??;
        let conversions = if certificate.is_none() && !state.cutovers.is_empty() {
            fa_registers::consolidate_trial_balance_unit_versions(&mut tb, &state)
                .map_err(BookError::from)?
        } else {
            Vec::new()
        };
        (state.units, conversions)
    } else {
        (
            units_at_known_at(&book, tb.known_at).into_owned(),
            Vec::new(),
        )
    };
    validate_trial_balance_units(&tb, &render_units)?;
    // A requested document is rendered (a missing clock tick refused) and
    // written before a certificate is retained or the report emitted.
    let rendering = render
        .as_ref()
        .map(|request| {
            let rendering = render_trial_balance_document(
                &book, &ctx.files, &read_cap, &tb, &selection, request,
            )?;
            write_rendering(&ctx.files, request, &rendering)?;
            Ok::<_, Fail>(rendering)
        })
        .transpose()?;
    let retained = certificate
        .as_ref()
        .zip(certify_cap.as_ref())
        .map(|(certificate, cap)| {
            notary::retain_report_certificate(&mut book, &ctx.files, args, certificate, cap)
        })
        .transpose()?;
    let digest = certificate
        .as_ref()
        .map(|certificate| hex(&certificate.digest));
    render_trial_balance_with_conversions(
        out,
        &render_units,
        &tb,
        &selection,
        digest.as_deref(),
        served.as_ref(),
        &unit_conversions,
    )?;
    if let (Some(certificate), Some((bytes, retained))) = (certificate.as_ref(), retained) {
        notary::emit_report_certificate(out, args, certificate, &bytes, &retained);
    }
    if let (Some(request), Some(rendering)) = (render.as_ref(), rendering) {
        emit_rendering(out, request, rendering);
    }
    Ok(())
}

fn tb_scoped_activity_cmd(
    ctx: &mut Ctx<'_>,
    args: &Args,
    who: VId,
    read_cap: &Capability,
    certify_cap: Option<&Capability>,
) -> Result<(), Fail> {
    let flag = if args.flag("--known-at").is_some() {
        "--known-at"
    } else {
        "--as-known-at"
    };
    if args.flag_all("--as-known-at").len() + args.flag_all("--known-at").len() > 1 {
        return Err(usage(
            format!("{flag} may be supplied only once; --known-at and --as-known-at are aliases"),
            format!("{flag} HEAD or <u64 commit sequence>"),
        ));
    }
    let (known_at, requested_instant) = match args.flag(flag) {
        None | Some("HEAD") => (None, false),
        Some(value) if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
            let sequence = value.parse::<u64>().map_err(|_| {
                usage(
                    format!("{flag} commit sequence exceeds u64"),
                    format!("{flag} HEAD or an existing unsigned commit sequence"),
                )
            })?;
            (Some(CommitSeq(sequence)), false)
        }
        Some(value) => {
            fa_time::UtcInstant::parse(value).map_err(|error| {
                usage(
                    format!("invalid {flag} selector: {error}"),
                    format!("{flag} HEAD or <u64 commit sequence>"),
                )
            })?;
            (None, true)
        }
    };
    let files = &ctx.files;
    let mut computed: Option<(
        fa_registers::ScopedPeriodActivity,
        Option<fa::ScopedPeriodActivityCertificate>,
    )> = None;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        if requested_instant {
            let active_cap = certify_cap.unwrap_or(read_cap);
            fa_policy::admit_read(active_cap, who, book.context().book_id)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            book.admit_current(active_cap)??;
            let denial = fa_policy::reach(active_cap, &fa_policy::Reach::whole_book(true), None)
                .err()
                .unwrap_or_else(|| fa_policy::denial::Denial::OutOfScope {
                    caveat: "accounts",
                    value: "resolving a known-at instant requires whole-book authority".into(),
                });
            return Err(Fail::Refusal(fa_journal::policy::refusal(&denial)));
        }
        let periods = if let Some(fy) = args.flag("--fiscal-year") {
            let year: i32 = fy
                .parse()
                .map_err(|_| usage("--fiscal-year must be a year", "--fiscal-year 2026"))?;
            book.context()
                .calendar
                .periods_for_year(year)
                .map_err(|error| {
                    usage(
                        format!("cannot resolve fiscal year {year}: {error}"),
                        "select a valid fiscal year",
                    )
                })?
                .into_iter()
                .map(|p| p.code)
                .collect()
        } else {
            let mut periods: Vec<String> = args
                .flag_all("--period")
                .iter()
                .map(|p| (*p).to_string())
                .collect();
            periods.sort();
            periods.dedup();
            periods
        };
        if let Some(cap) = certify_cap {
            let certified = book.certify_scoped_period_activity(who, cap, &periods, known_at)??;
            if let Some(path) = args.flag("--certificate-out") {
                if path.is_empty() || path == "-" {
                    return Err(usage(
                        "--certificate-out names a new file; - is not an output file",
                        "use --certify to receive the complete certificate as hex on stdout",
                    ));
                }
                let target = files.resolve(path);
                if std::fs::symlink_metadata(&target).is_ok() {
                    return Err(usage(
                        format!("certificate output {path} already exists"),
                        "choose a new --certificate-out path; an existing file is never overwritten",
                    ));
                }
                if !target
                    .parent()
                    .is_some_and(|dir| dir.as_os_str().is_empty() || dir.is_dir())
                {
                    return Err(usage(
                        format!("the directory of certificate output {path} does not exist"),
                        "create the directory first, or choose a --certificate-out path in an existing one",
                    ));
                }
            }
            computed = Some((certified.report, Some(certified.certificate)));
        } else {
            let report = book.scoped_period_activity(who, read_cap, &periods, known_at)??;
            computed = Some((report, None));
        }
        Ok(())
    })?;
    let Some((report, certificate)) = computed else {
        return Err(Fail::Internal(
            "admitted scoped period-activity read produced no report".into(),
        ));
    };
    ctx.out.at_prefix(&book, report.subtree.known_at);
    if let (Some(cert), Some(cap)) = (certificate, certify_cap) {
        let (bytes, retained) = notary::retain_scoped_period_activity_certificate(
            &mut book, &ctx.files, args, &cert, cap,
        )?;
        let digest = hex(&cert.digest);
        render_scoped_trial_balance(
            &ctx.out,
            &book,
            &report,
            &cert.scope_commitment,
            Some(&digest),
        )?;
        notary::emit_scoped_period_activity_certificate(&ctx.out, args, &cert, &bytes, &retained);
    } else {
        let visible_accounts = report.subtree.account_vids();
        let scope_commitment = fa::scoped_activity::compute_scope_commitment(
            book.context().book_id,
            report.subtree.known_at,
            report.subtree.chart_epoch,
            &report.trial_balance.periods,
            &report.subtree.roots,
            &visible_accounts,
            &report.subtree.subtree_digest,
        )?;
        render_scoped_trial_balance(&ctx.out, &book, &report, &scope_commitment, None)?;
    }
    Ok(())
}

/// A trunk trial balance (stock, activity or as-of) as a rendered document
/// (fa-cet): one table per native unit, each row an account's debits,
/// credits and net, exactly as `fa tb` reports them.
fn render_trial_balance_document(
    book: &impl ReadSource,
    files: &Files,
    capability: &Capability,
    tb: &fa_registers::TrialBalance,
    selection: &TrialBalanceSelection,
    request: &RenderRequest<'_>,
) -> Result<Rendering, Fail> {
    let render_units = units_at_known_at(book.book(), tb.known_at);
    let specs = unit_format_specs(
        &render_units,
        tb.rows
            .iter()
            .map(|row| row.unit_id)
            .chain(tb.unit_totals.keys().copied()),
    )?;
    if specs.is_empty() {
        return Err(usage(
            "the trial balance has no rows, so there is no document to render",
            "post entries first, or read it without --render",
        ));
    }
    let effective_label = match selection {
        TrialBalanceSelection::AsOf(day) => format!("as of {}", day.render()),
        TrialBalanceSelection::Activity(periods) => format!("activity {}", periods.join(", ")),
        TrialBalanceSelection::Periods(periods) => match tb.effective_through {
            Some(day) => format!("{} (through {})", periods.join(", "), day.render()),
            None => periods.join(", "),
        },
    };
    let input = fa::TrialBalanceIrInput {
        book_id: book.book().context().book_id,
        branch_id: Id128::TRUNK,
        known_at: tb.known_at.0,
        effective_label,
        activity_only: tb.activity,
        rows: tb
            .rows
            .iter()
            .map(|row| fa::TrialBalanceIrRow {
                account_code: row.code.clone(),
                account_name: row.name.clone(),
                unit_id: row.unit_id,
                debits: row.debits,
                credits: row.credits,
            })
            .collect(),
    };
    let ir = fa::render_trial_balance_ir(&input, &specs)
        .map_err(|e| statement_render_fail("trial balance IR", e))?;
    render_ir(book, files, capability, request, &ir)
}

/// Map `StatementError` from IR construction or document rendering to a typed
/// `FA-REF-152` refusal (`exit::REFUSAL` = 3) for input, capacity, overflow,
/// definition, partition, and identity errors, while keeping genuine codec
/// (`Encode`/`Decode`) failures at `Fail::Internal` (`exit::FOUNDATION` = 5).
pub(crate) fn statement_render_fail(context: &str, error: fa::StatementError) -> Fail {
    match error {
        fa::StatementError::Encode(_) | fa::StatementError::Decode(_) => {
            Fail::Internal(format!("{context}: {error}"))
        }
        other => Fail::Refusal(fa_journal::Refusal::new(
            fa::statements::STATEMENT_INVALID,
            fa_journal::exit::REFUSAL,
            format!("{context}: {other}"),
            "plan §12.1 / §12.5, fa:statement-markdown-ir:v1",
            "narrow the rendered report scope (period, account, or unit), shorten columns/labels, or render Markdown/HTML instead of a constrained page format",
        )),
    }
}

pub(crate) fn render_summary_trial_balance(
    out: &Out,
    book: &Book,
    summary: &fa::SummaryTrialBalance,
    selection: &TrialBalanceSelection,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let units = units_at_known_at(book, summary.source.known_at);
    let units = units.as_ref();
    validate_trial_balance_units(&summary.source, units)?;
    let periods: &[String] = match selection {
        TrialBalanceSelection::Periods(periods) | TrialBalanceSelection::Activity(periods) => {
            periods
        }
        TrialBalanceSelection::AsOf(_) => &[],
    };
    out.known_at(summary.source.known_at);
    out.effective(match selection {
        TrialBalanceSelection::AsOf(date) => format!("as-of:{date}"),
        _ => periods_selector(periods),
    });
    let render = |unit: u32, m: i128| render_amount(Amount::new(fa_money::UnitId(unit), m), units);
    let groups: Vec<Json> = summary
        .groups
        .iter()
        .map(|g| {
            let rows: Vec<Json> = g
                .rows
                .iter()
                .map(|r| {
                    Ok(obj(vec![
                        ("code", s(&r.code)),
                        ("name", s(&r.name)),
                        ("type", s(r.account_type.name().unwrap_or("?"))),
                        ("debits", s(render(r.unit_id, r.debits)?)),
                        ("credits", s(render(r.unit_id, r.credits)?)),
                        (
                            "net",
                            s(render(r.unit_id, tb_net(&r.code, r.debits, r.credits)?)?),
                        ),
                        ("debits_pending", s(render(r.unit_id, r.debits_pending)?)),
                        ("credits_pending", s(render(r.unit_id, r.credits_pending)?)),
                    ]))
                })
                .collect::<Result<_, Fail>>()?;
            Ok(obj(vec![
                ("code", s(&g.account.code)),
                ("name", s(&g.account.name)),
                (
                    "type",
                    s(AccountType(g.account.account_type).name().unwrap_or("?")),
                ),
                ("leaf", Json::Bool(g.account.is_leaf)),
                (
                    "leaves",
                    Json::Arr(g.leaves.iter().map(|l| s(&l.code)).collect()),
                ),
                ("rows", Json::Arr(rows)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    let pending_totals: Vec<Json> = summary
        .pending_unit_totals
        .iter()
        .map(|(u, (d, c))| {
            Ok(obj(vec![
                (
                    "unit",
                    s(registered_unit_code(fa_money::UnitId(*u), units)?),
                ),
                ("debits_pending", s(render(*u, *d)?)),
                ("credits_pending", s(render(*u, *c)?)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    let totals: Vec<Json> = summary
        .unit_totals
        .iter()
        .map(|(u, (d, c))| {
            Ok(obj(vec![
                (
                    "unit",
                    s(registered_unit_code(fa_money::UnitId(*u), units)?),
                ),
                ("debits", s(render(*u, *d)?)),
                ("credits", s(render(*u, *c)?)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    let uncovered: Vec<Json> = summary
        .uncovered_leaves
        .iter()
        .map(|l| s(&l.code))
        .collect();
    out.event_with_certificate(
        "summary_trial_balance",
        vec![
            ("periods", Json::Arr(periods.iter().map(s).collect())),
            ("known_at", Json::Int(i128::from(summary.source.known_at.0))),
            (
                "effective_through",
                summary
                    .source
                    .effective_through
                    .map_or(Json::Null, |d| s(d.render())),
            ),
            ("activity", Json::Bool(summary.source.activity)),
            (
                "mode",
                s(if summary.source.activity {
                    "activity"
                } else {
                    "stock"
                }),
            ),
            ("complete", Json::Bool(summary.is_complete())),
            ("balanced", Json::Bool(summary.is_complete_and_balanced())),
            ("groups", Json::Arr(groups)),
            ("uncovered_leaves", Json::Arr(uncovered)),
            ("unit_totals", Json::Arr(totals)),
            ("pending_unit_totals", Json::Arr(pending_totals)),
        ],
        &format!(
            "summary trial balance · {} group(s) · complete={} · balanced={}",
            summary.groups.len(),
            summary.is_complete(),
            summary.is_complete_and_balanced()
        ),
        certificate,
    );
    Ok(())
}

/// Check presentation inputs before retaining a certificate or emitting any
/// report. Even a zero total must name a registered unit.
pub(super) fn validate_trial_balance_units(
    tb: &fa_registers::TrialBalance,
    units: &fa_money::UnitRegistry,
) -> Result<(), Fail> {
    for unit in tb
        .rows
        .iter()
        .map(|row| row.unit_id)
        .chain(tb.unit_totals.keys().copied())
        .chain(tb.pending_unit_totals.keys().copied())
    {
        registered_unit_code(fa_money::UnitId(unit), units)?;
    }
    Ok(())
}

/// A report's `--render md|html|svg|pdf|pdfa [--out <new-file>] [--fmd-bin <path>]`
/// request (fa-cet), checked before the book is read.
pub(crate) struct RenderRequest<'a> {
    pub(crate) format: fa::StatementRenderFormat,
    pub(crate) out: Option<&'a str>,
    pub(crate) fmd_bin: Option<&'a str>,
}

pub(crate) fn render_request<'a>(
    args: &'a Args,
    example: &str,
) -> Result<Option<RenderRequest<'a>>, Fail> {
    if args.flag_all("--render").len() > 1
        || args.flag_all("--out").len() > 1
        || args.flag_all("--fmd-bin").len() > 1
    {
        return Err(usage(
            "--render, --out and --fmd-bin may each be supplied only once",
            example,
        ));
    }
    let Some(raw) = args.flag("--render") else {
        if args.flag("--out").is_some() {
            return Err(usage("--out names the file --render writes", example));
        }
        if args.flag("--fmd-bin").is_some() {
            return Err(usage("--fmd-bin requires --render and --out", example));
        }
        return Ok(None);
    };
    let format =
        fa::StatementRenderFormat::parse(raw).map_err(|e| usage(e.to_string(), example))?;
    let out = args.flag("--out");
    if out.is_some_and(|path| path.is_empty() || path == "-") {
        return Err(usage(
            "--out names a new file; - is not an output file",
            example,
        ));
    }
    let fmd_bin = args.flag("--fmd-bin");
    if fmd_bin.is_some_and(|path| path.is_empty()) {
        return Err(usage("--fmd-bin names a franken_markdown binary", example));
    }
    if out.is_none() && (format != fa::StatementRenderFormat::Markdown || fmd_bin.is_some()) {
        return Err(usage(
            format!(
                "--render {} writes a document file: name a new one with --out",
                format.as_str()
            ),
            example,
        ));
    }
    Ok(Some(RenderRequest {
        format,
        out,
        fmd_bin,
    }))
}

/// The registered display metadata (code, scale) of each unit `ids` names.
pub(crate) fn unit_format_specs(
    units: &fa_money::UnitRegistry,
    ids: impl IntoIterator<Item = u32>,
) -> Result<Vec<fa::UnitFormatSpec>, Fail> {
    let mut specs: Vec<fa::UnitFormatSpec> = Vec::new();
    for id in ids {
        if specs.iter().any(|spec| spec.unit_id == id) {
            continue;
        }
        let code = registered_unit_spelling(fa_money::UnitId(id), units)?;
        let scale = units
            .get(fa_money::UnitId(id))
            .map(|unit| unit.scale)
            .ok_or_else(|| Fail::Internal(format!("unit {id} has no registered scale")))?;
        specs.push(fa::UnitFormatSpec {
            unit_id: id,
            code,
            scale,
        });
    }
    Ok(specs)
}

/// A report rendered as its `--render` request asks (fa-cet), before
/// anything is written: HTML, SVG and PDF are dated by the latest
/// corroborated TimeEvidence tick known at the report's own frontier, never
/// the wall clock, so one report renders to the same bytes whenever it is
/// rendered; with no such tick only Markdown, which carries no date,
/// renders. A PDF/A is checked by the PDF/A-2b validator.
pub(crate) struct Rendering {
    pub(crate) bytes: Vec<u8>,
    pub(crate) tick: Option<fa_journal::Tick>,
    pub(crate) pdfa_valid: bool,
    pub(crate) ir_digest: [u8; 32],
    pub(crate) markdown: String,
    pub(crate) already_written: bool,
}

pub(crate) fn render_ir(
    book: &impl ReadSource,
    files: &Files,
    capability: &Capability,
    request: &RenderRequest<'_>,
    ir: &fa::StatementMarkdownIr,
) -> Result<Rendering, Fail> {
    use fa::StatementRenderFormat as Format;
    let require_tick = || -> Result<fa_journal::Tick, Fail> {
        book.corroborated_tick_at(capability, CommitSeq(ir.known_at))??
            .ok_or_else(|| {
                Fail::Environment(format!(
                    "--render {} dates the document by the book's latest corroborated clock tick known at {}, and none is retained; render Markdown (--render md), which carries no date, or let fad's timed work journal TimeEvidence ticks first",
                    request.format.as_str(),
                    ir.known_at
                ))
            })
    };
    if let Some(bin_raw) = request.fmd_bin {
        let out_str = request
            .out
            .ok_or_else(|| usage("--fmd-bin requires --out <new-file>", "--out <new-file>"))?;
        let out_resolved = files.resolve(out_str);
        if out_resolved.exists() {
            return Err(usage(
                format!("cannot create rendering file {out_str}: file already exists"),
                "choose a new --out path; an existing file is never overwritten",
            ));
        }
        let tick = if request.format == Format::Markdown {
            None
        } else {
            Some(require_tick()?)
        };
        let epoch_secs = tick
            .as_ref()
            .map_or(0, |t| t.observed_utc_ns / 1_000_000_000);
        let bin_path = std::path::Path::new(bin_raw);
        let resolved_bin = if bin_path.components().count() > 1 {
            Some(files.resolve(bin_raw))
        } else {
            Some(bin_path.to_path_buf())
        };
        let receipt: fa::FmdRenderReceipt = fa::invoke_fmd_render(
            ir,
            request.format,
            epoch_secs,
            &out_resolved,
            resolved_bin.as_deref(),
        )
        .map_err(|e| Fail::Environment(e.to_string()))?;
        let pdfa_valid = receipt.format == Format::Pdfa2b;
        if pdfa_valid {
            fa::validate_pdfa2b(&receipt.output_bytes).map_err(|e| Fail::Verification {
                message: format!("the rendered PDF/A-2b fails its validator: {e}"),
                detail: Json::Null,
                cite: Some("ISO 19005-2 (PDF/A-2b), fa-cet".into()),
                fix: Some("render --render pdf instead, and report this as a defect".into()),
            })?;
        }
        let _ = (
            &receipt.output_digest,
            &receipt.output_path,
            receipt.source_date_epoch,
        );
        return Ok(Rendering {
            bytes: receipt.output_bytes,
            tick,
            pdfa_valid,
            ir_digest: receipt.ir_digest.0,
            markdown: ir.markdown.clone(),
            already_written: true,
        });
    }
    type Renderer = fn(&fa::StatementMarkdownIr, u64) -> Result<Vec<u8>, fa::StatementError>;
    let dated = |render: Renderer| -> Result<(Vec<u8>, Option<fa_journal::Tick>), Fail> {
        let tick = require_tick()?;
        let bytes = render(ir, tick.observed_utc_ns / 1_000_000_000).map_err(|e| {
            statement_render_fail(&format!("rendering {}", request.format.as_str()), e)
        })?;
        Ok((bytes, Some(tick)))
    };
    let (bytes, tick) = match request.format {
        Format::Markdown => (ir.markdown.as_bytes().to_vec(), None),
        Format::Html => dated(fa::render_html)?,
        Format::Svg => dated(fa::render_svg)?,
        Format::Pdf => dated(fa::render_pdf)?,
        Format::Pdfa2b => dated(fa::render_pdfa)?,
    };
    let pdfa_valid = request.format == Format::Pdfa2b;
    if pdfa_valid {
        fa::validate_pdfa2b(&bytes).map_err(|e| Fail::Verification {
            message: format!("the rendered PDF/A-2b fails its validator: {e}"),
            detail: Json::Null,
            cite: Some("ISO 19005-2 (PDF/A-2b), fa-cet".into()),
            fix: Some("render --render pdf instead, and report this as a defect".into()),
        })?;
    }
    let ir_digest = ir
        .digest()
        .map_err(|e| Fail::Internal(format!("rendering IR digest: {e}")))?
        .0;
    Ok(Rendering {
        bytes,
        tick,
        pdfa_valid,
        ir_digest,
        markdown: ir.markdown.clone(),
        already_written: false,
    })
}

/// Write a rendering to its new `--out` file, before the report is emitted
/// or its certificate retained, so a path that cannot be written refuses
/// the whole command.
pub(crate) fn write_rendering(
    files: &Files,
    request: &RenderRequest<'_>,
    rendering: &Rendering,
) -> Result<(), Fail> {
    if rendering.already_written {
        return Ok(());
    }
    match request.out {
        Some(path) => write_new_output_file(files, path, &rendering.bytes, "rendering", "--out"),
        None => Ok(()),
    }
}

/// Emit `rendered` after the report; without `--out` (Markdown only) the
/// document travels inline.
pub(crate) fn emit_rendering(out: &Out, request: &RenderRequest<'_>, rendering: Rendering) {
    let digest = fa_model::domain_digest(b"fa:rendering-file:v1", &[&rendering.bytes]);
    let inline = request.out.is_none().then_some(rendering.markdown);
    let human = match (&inline, request.out) {
        (Some(markdown), _) => markdown.trim_end().to_string(),
        (None, path) => format!(
            "rendered {} ({} bytes) to {}",
            request.format.as_str(),
            rendering.bytes.len(),
            path.unwrap_or_default()
        ),
    };
    let tick = rendering.tick.as_ref();
    out.event(
        "rendered",
        vec![
            ("format", s(request.format.as_str())),
            ("ir_digest", s(hex(&rendering.ir_digest))),
            ("digest", s(hex(&digest))),
            ("bytes", Json::Int(rendering.bytes.len() as i128)),
            ("out", request.out.map_or(Json::Null, s)),
            (
                "created",
                tick.map_or(Json::Null, |tick| {
                    s(fa::format_utc_epoch_iso8601(
                        tick.observed_utc_ns / 1_000_000_000,
                    ))
                }),
            ),
            (
                "tick",
                tick.map_or(Json::Null, |tick| s(format!("{:032x}", tick.entry.0))),
            ),
            (
                "pdfa_valid",
                if rendering.pdfa_valid {
                    Json::Bool(true)
                } else {
                    Json::Null
                },
            ),
            ("markdown", inline.map_or(Json::Null, s)),
        ],
        &human,
    );
}

/// The flag for the word at `at` in a report of one account on one day, or
/// `None` when that flag is given already.
pub(super) fn account_or_day(args: &Args, at: usize) -> Option<&'static str> {
    let day = DateDay::parse(args.positional.get(at)?).is_ok();
    let flag = if day { "--as-of" } else { "--account" };
    args.flag(flag).is_none().then_some(flag)
}

pub(crate) fn open_items_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const RENDER_EXAMPLE: &str = "fa open-items --account 1200 [--render md | --render pdfa --out open-items.pdf] --book <dir>";
    let render_req = render_request(args, RENDER_EXAMPLE)?;
    if render_req.is_some() && args.flag("--account").is_none() {
        return Err(usage(
            "`fa open-items --render` renders one account's open-items schedule: pass --account <code>",
            RENDER_EXAMPLE,
        ));
    }
    if args.positional.len() != 1 {
        return Err(stray_word(
            args,
            1,
            "open-items",
            account_or_day(args, 1),
            "",
            "fa open-items [--account <code>] [--as-of YYYY-MM-DD] [--as-known-at HEAD|<seq>|<RFC3339>] --book <dir>",
        ));
    }
    if args.flag_all("--as-of").len() > 1 {
        return Err(usage(
            "--as-of may be supplied only once",
            "fa open-items --help",
        ));
    }
    if args.flag_all("--certificate-out").len() > 1 {
        return Err(usage(
            "--certificate-out may be supplied only once",
            "fa open-items --help",
        ));
    }
    for flag in ["--csv-out", "--applications-csv-out"] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("{flag} may be supplied only once"),
                "fa open-items --help",
            ));
        }
    }
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let as_of_day = if let Some(as_of) = args.flag("--as-of") {
        if certify {
            return Err(usage(
                "--as-of open-items snapshot cannot be combined with --certify; use `fa gl aging` for effective-date aging",
                "fa open-items [--account <code>] --as-of YYYY-MM-DD --book <dir>",
            ));
        }
        Some(DateDay::parse(as_of).map_err(|e| {
            usage(
                format!("{e}; --as-of requires a civil date; instant selectors are unsupported"),
                "--as-of YYYY-MM-DD",
            )
        })?)
    } else {
        None
    };
    let who = ctx.principal(args);
    let read_cap = ctx.capability(
        args,
        if certify {
            &["read", "produce"]
        } else {
            &["read"]
        },
    )?;
    let certify_cap = if as_of_day.is_none() && certify {
        Some(read_cap.clone())
    } else {
        None
    };
    let is_scenario_branch = args
        .flag("--branch")
        .is_some_and(|branch| branch != "trunk");
    let mut resolved_coordinate = None;
    let mut admitted_seq = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        if let Some(capability) = certify_cap.as_ref() {
            admit_direct_certification(
                book,
                capability,
                "certifying and retaining an open-items report",
            )?;
            let known_at = if !is_scenario_branch {
                let coordinate = known_at_read_flag(args, book, out, capability)?;
                resolved_coordinate = Some(coordinate);
                coordinate.0
            } else {
                None
            };
            prepare_native_certificate_history(book, capability, known_at)?;
        } else {
            let scope = book.read_scope(who, &read_cap)??;
            if !is_scenario_branch {
                let coordinate = known_at_read_flag(args, book, out, &read_cap)?;
                let seq = if let Some(day) = as_of_day {
                    scope.admit_as_of(day, coordinate.0)??
                } else {
                    let account = args
                        .flag("--account")
                        .map(|code| account_vid(book.context().book_id, code));
                    scope.admit_report(&ReportSelection::OpenItems { account }, coordinate.0)??
                };
                if let Some(requested) = coordinate.0
                    && let super::RecordedSeqCheck::BeyondHead(head) =
                        super::check_recorded_seq_not_future(book, &read_cap, requested)?
                {
                    let msg = match head {
                        Some(head) => format!(
                            "known-at sequence {} is beyond book head {}",
                            requested.0, head.0
                        ),
                        None => format!("known-at sequence {} is beyond book head", requested.0),
                    };
                    return Err(Fail::Book(BookError::Registers(
                        fa_registers::RegisterError::InvalidSelection(msg),
                    )));
                }
                resolved_coordinate = Some(coordinate);
                admitted_seq = Some(seq);
            }
        }
        Ok(())
    })?;
    let account = args
        .flag("--account")
        .map(|code| account_vid(book.context().book_id, code));
    let (known_at, requested_utc_ns) = match resolved_coordinate {
        Some(coordinate) => coordinate,
        None => known_at_read_flag(args, &book, out, &read_cap)?,
    };
    if let Some(seq) = admitted_seq {
        out.at_prefix(&book, seq);
    } else if let Some(seq) = known_at {
        out.at_prefix(&book, seq);
    } else {
        out.at_book(&book)?;
    }
    let (report, certificate) = if let Some(day) = as_of_day {
        // Judged against the scope caveats before the query is constructed
        // (doctrine 8, fa-0x0): the snapshot reaches every period that
        // starts by its day.
        book.read_scope(who, &read_cap)??
            .admit_as_of(day, known_at)??;
        let snapshot = book.open_items_as_of(&read_cap, account, day, known_at)??;
        out.effective(format!("as-of:{day}"));
        let chart = book
            .read_scope(who, &read_cap)??
            .accounts_as_of(day, Some(snapshot.known_at))??;
        let needed: std::collections::BTreeSet<VId> = snapshot
            .items
            .iter()
            .map(|i| i.account)
            .chain(account)
            .collect();
        let mut accounts = std::collections::BTreeMap::new();
        for row in chart {
            if row.created_at <= snapshot.known_at && needed.contains(&row.vid) {
                accounts.insert(row.vid, row);
            }
        }
        if let Some(acc) = account
            && !accounts.contains_key(&acc)
        {
            return Err(fa_journal::Refusal::unknown_account(acc, snapshot.known_at).into());
        }
        (
            fa_registers::open_items::OpenItemsReport {
                known_at: snapshot.known_at,
                account_filter: account,
                accounts,
                items: snapshot.items,
            },
            None,
        )
    } else if let Some(capability) = certify_cap.as_ref() {
        book.prepare_native_certificate_history(capability, known_at)?;
        let selection = ReportSelection::OpenItems { account };
        book.read_scope(who, &read_cap)??
            .admit_report(&selection, known_at)??;
        let certified = match requested_utc_ns {
            Some(instant) => book.certify_report_at_instant(&read_cap, selection, instant)??,
            None => book.certify_report(&read_cap, selection, known_at)??,
        };
        out.time_selection(certified.certificate.time_selection.as_ref());
        let ReportOutput::OpenItems(report) = certified.report else {
            return Err(Fail::Internal(
                "open-items certification returned another report kind".into(),
            ));
        };
        (report, Some(certified.certificate))
    } else {
        // Open items reach the whole book (doctrine 8, fa-0x0).
        book.read_scope(who, &read_cap)??
            .admit_report(&ReportSelection::OpenItems { account }, known_at)??;
        (book.open_items_report(&read_cap, account, known_at)??, None)
    };
    let hist_units = units_at_known_at(&book, report.known_at);
    validate_open_items_report(&report, &hist_units)?;
    let rendering = render_req
        .as_ref()
        .map(|request| {
            let acc_vid = account.ok_or_else(|| {
                usage(
                    "`fa open-items --render` requires --account <code>",
                    RENDER_EXAMPLE,
                )
            })?;
            let acc_row = report.accounts.get(&acc_vid).ok_or_else(|| {
                Fail::Internal(format!(
                    "open-items report omits account {:032x}",
                    acc_vid.0
                ))
            })?;
            let mut item_units: std::collections::BTreeSet<u32> =
                report.items.iter().map(|i| i.unit_id).collect();
            let unit_id = match item_units.len() {
                0 => book.base_unit().0,
                1 => item_units.pop_first().unwrap(),
                _ => {
                    return Err(usage(
                        "`fa open-items --render` requires a single-currency open-items set",
                        RENDER_EXAMPLE,
                    ));
                }
            };
            let specs = unit_format_specs(&hist_units, [unit_id])?;
            let mut ir_items = Vec::with_capacity(report.items.len());
            for item in &report.items {
                let settled = item
                    .original
                    .checked_sub(item.open)
                    .ok_or_else(|| Fail::Internal("open-items settled amount overflow".into()))?;
                ir_items.push(fa::OpenItemIrRow {
                    item_vid_hex: format!("{:032x}:{}", item.entry.0, item.ordinal),
                    effective_date: item.effective_date.render(),
                    counterparty_or_memo: format!("leg {}", item.ordinal),
                    original_amount: item.original,
                    settled_amount: settled,
                    open_amount: item.open,
                });
            }
            let input = fa::OpenItemsIrInput {
                book_id: book.context().book_id,
                branch_id: Id128::TRUNK,
                known_at: report.known_at.0,
                account_code: acc_row.code.clone(),
                account_name: acc_row.name.clone(),
                unit_id,
                items: ir_items,
            };
            let ir = fa::render_open_items_ir(&input, &specs)
                .map_err(|e| statement_render_fail("open-items IR", e))?;
            let rendering = render_ir(&book, &ctx.files, &read_cap, request, &ir)?;
            write_rendering(&ctx.files, request, &rendering)?;
            Ok::<_, Fail>(rendering)
        })
        .transpose()?;
    // The same report as text CSV (fa-registers' exact exporters): every
    // item with its original, applied and open mantissas, and every
    // application against those items, undone ones included. New files only,
    // written after admission.
    type Csv = fn(
        &fa_registers::open_items::OpenItemsReport,
    ) -> Result<String, fa_registers::RegisterError>;
    let exporters: [(&str, Csv); 2] = [
        (
            "--csv-out",
            fa_registers::open_items::OpenItemsReport::to_csv,
        ),
        (
            "--applications-csv-out",
            fa_registers::open_items::OpenItemsReport::applications_to_csv,
        ),
    ];
    for (flag, render) in exporters {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("{flag} may be supplied only once"),
                "fa open-items --help",
            ));
        }
        if let Some(path) = args.flag(flag) {
            let csv = render(&report).map_err(BookError::Registers)?;
            write_new_output_file(&ctx.files, path, csv.as_bytes(), "open-items", flag)?;
        }
    }
    let retained = certificate
        .as_ref()
        .zip(certify_cap.as_ref())
        .map(|(certificate, cap)| {
            notary::retain_report_certificate(&mut book, &ctx.files, args, certificate, cap)
        })
        .transpose()?;
    let digest = certificate
        .as_ref()
        .map(|certificate| hex(&certificate.digest));
    render_open_items(out, &book, &report, digest.as_deref())?;
    if let (Some(certificate), Some((bytes, retained))) = (certificate.as_ref(), retained) {
        notary::emit_report_certificate(out, args, certificate, &bytes, &retained);
    }
    if let (Some(request), Some(rendering)) = (render_req.as_ref(), rendering) {
        emit_rendering(out, request, rendering);
    }
    Ok(())
}

/// Refuse corrupt presentation inputs before retaining or emitting a report.
fn validate_open_items_report(
    report: &fa_registers::open_items::OpenItemsReport,
    units: &fa_money::UnitRegistry,
) -> Result<(), Fail> {
    for account in report
        .items
        .iter()
        .map(|item| item.account)
        .chain(report.account_filter)
    {
        if !report.accounts.contains_key(&account) {
            return Err(Fail::Internal(format!(
                "open-items report omits account {:032x} at sequence {}",
                account.0, report.known_at.0
            )));
        }
    }
    for item in &report.items {
        registered_unit_code(fa_money::UnitId(item.unit_id), units)?;
    }
    Ok(())
}

/// Account labels and item history belong to the same resolved snapshot.
/// Replay uses this renderer without observing the present chart.
pub(crate) fn render_open_items(
    out: &Out,
    book: &Book,
    report: &fa_registers::open_items::OpenItemsReport,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let render_units = super::units_at_known_at(book, report.known_at);
    let units = render_units.as_ref();
    validate_open_items_report(report, units)?;
    out.known_at(report.known_at);
    let items = &report.items;
    let code_of = |vid: VId| {
        report
            .accounts
            .get(&vid)
            .map(|account| account.code.as_str())
            .ok_or_else(|| {
                Fail::Internal(format!(
                    "open-items report omits account {:032x} at sequence {}",
                    vid.0, report.known_at.0
                ))
            })
    };
    let filter = report.account_filter.map(code_of).transpose()?;
    let render = |unit: u32, m: i128| render_amount(Amount::new(fa_money::UnitId(unit), m), units);
    let rows: Vec<Json> = items
        .iter()
        .map(|i| {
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
                ("original", s(render(i.unit_id, i.original)?)),
                ("applied", s(render(i.unit_id, i.applied)?)),
                ("applied_out", s(render(i.unit_id, i.applied_out)?)),
                ("open", s(render(i.unit_id, i.open)?)),
                (
                    "applications",
                    Json::Arr(
                        i.applications
                            .iter()
                            .map(|a| {
                                Ok(obj(vec![
                                    ("entry", s(format!("{:032x}", a.entry.0))),
                                    ("ordinal", Json::Int(i128::from(a.ordinal))),
                                    ("amount", s(render(i.unit_id, a.amount)?)),
                                    ("recorded_at", Json::Int(i128::from(a.recorded_at.0))),
                                    ("live", Json::Bool(a.live)),
                                ]))
                            })
                            .collect::<Result<_, Fail>>()?,
                    ),
                ),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    if out.json {
        out.event_with_certificate(
            "open_items",
            vec![
                ("account", filter.map_or(Json::Null, s)),
                ("count", Json::Int(items.len() as i128)),
                ("items", Json::Arr(rows)),
            ],
            "",
            certificate,
        );
    } else {
        out.line(out.style().header(&format!(
            "{:<10} {:<34} {:>3} {:<6} {:>18} {:>18} {:>18} {:>18}",
            "account", "entry", "leg", "side", "original", "applied", "applied_out", "open"
        )));
        for i in items {
            out.line(format!(
                "{:<10} {:<34} {:>3} {:<6} {:>18} {:>18} {:>18} {:>18}",
                code_of(i.account)?,
                format!("{:032x}", i.entry.0),
                i.ordinal,
                if i.side == Side::Debit {
                    "debit"
                } else {
                    "credit"
                },
                render(i.unit_id, i.original)?,
                render(i.unit_id, i.applied)?,
                render(i.unit_id, i.applied_out)?,
                render(i.unit_id, i.open)?
            ));
        }
        // A settled item stays in the list with nothing left on it.
        let open = items.iter().filter(|item| item.open != 0).count();
        out.line(format!(
            "{open} open item(s), {} settled",
            items.len() - open
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// gl (detail | roll-forward | aging | cash-flow)
// ---------------------------------------------------------------------------

/// Called after current read admission. Existing GL certificate formats bind
/// a sequence, so an instant request must not silently lose its TimeEvidence.
pub(super) fn gl_known_at(
    args: &Args,
    book: &Book,
    out: &Out,
    capability: &Capability,
) -> Result<Option<CommitSeq>, Fail> {
    let (known_at, requested_utc_ns) = known_at_flag(args, book, out, capability)?;
    if let (Some(sequence), Some(_)) = (known_at, requested_utc_ns)
        && (args.switch("--certify") || args.flag("--certificate-out").is_some())
    {
        // The format refusal can leave the opener before its usual stamp.
        out.at_prefix(book, sequence);
        return Err(usage(
            "GL certificates bind a recorded sequence; instant-resolution evidence is not part of this certificate format",
            format!(
                "use --as-known-at {} to certify this resolved GL report",
                sequence.0
            ),
        ));
    }
    Ok(known_at)
}

pub(crate) fn parse_gl_scope(
    args: &Args,
    book: &impl ReadSource,
    capability: &Capability,
    out: &Out,
    default_label: &str,
    example: &str,
) -> Result<RollForwardRequest, Fail> {
    let known_at = gl_known_at(args, book.book(), out, capability)?;
    if let Some(seq) = known_at {
        out.known_at(seq);
    }
    let accounts: Vec<VId> = args
        .flag_all("--account")
        .into_iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|code| account_vid(book.book().context().book_id, code))
        .collect();
    if accounts.is_empty() {
        return Err(usage("--account is required", example));
    }
    let window = parse_gl_window(args, book, capability, out, known_at, default_label)?;
    Ok(RollForwardRequest {
        accounts,
        units: window.units,
        label: window.label,
        effective_from: window.from,
        effective_through: window.to,
        known_at,
    })
}

/// The selection every gl view shares after its accounts: native units
/// (the book's base unit when none is named), inclusive civil dates and the
/// label. `known_at` is the view's already-resolved frontier.
pub(super) struct GlWindow {
    pub(super) units: Vec<u32>,
    pub(super) from: DateDay,
    pub(super) to: DateDay,
    pub(super) label: String,
}

pub(super) fn parse_gl_window(
    args: &Args,
    book: &impl ReadSource,
    capability: &Capability,
    out: &Out,
    known_at: Option<CommitSeq>,
    default_label: &str,
) -> Result<GlWindow, Fail> {
    let (from, to) = report_dates(args)?.resolve(book, capability, known_at)?;
    let units = parse_gl_units(args, book, capability, known_at, to)?;
    let label = args.flag("--label").unwrap_or(default_label).to_string();
    out.effective(format!("between:{from}..{to}"));
    Ok(GlWindow {
        units,
        from,
        to,
        label,
    })
}

/// The inclusive civil dates a report covers, as they were asked for.
pub(crate) enum ReportDates<'a> {
    Days(DateDay, DateDay),
    Period(&'a str),
}

impl ReportDates<'_> {
    pub(crate) fn resolve(
        self,
        book: &impl ReadSource,
        capability: &Capability,
        known_at: Option<CommitSeq>,
    ) -> Result<(DateDay, DateDay), Fail> {
        match self {
            Self::Days(from, to) => Ok((from, to)),
            Self::Period(code) => period_dates(book, capability, code, known_at),
        }
    }
}

/// One `--period`, or `--from` and `--to`. This needs no book, so a wrong
/// flag is answered before one is opened.
pub(crate) fn report_dates(args: &Args) -> Result<ReportDates<'_>, Fail> {
    let day = |flag: &str| -> Result<DateDay, Fail> {
        DateDay::parse(args.require(flag, "YYYY-MM-DD, or --period <code>")?).map_err(|e| {
            usage(
                format!("{e}; {flag} requires a civil date"),
                format!("{flag} YYYY-MM-DD"),
            )
        })
    };
    let periods = args.flag_all("--period");
    let Some(code) = periods.first() else {
        return Ok(ReportDates::Days(day("--from")?, day("--to")?));
    };
    if periods.len() > 1 || args.flag("--from").is_some() || args.flag("--to").is_some() {
        return Err(usage(
            "--period fixes the first and the last day, so it takes no second --period, --from or --to",
            "--period <code>, or --from YYYY-MM-DD --to YYYY-MM-DD across several periods",
        ));
    }
    Ok(ReportDates::Period(code))
}

/// The first and the last civil day of one period of this book.
pub(crate) fn period_dates(
    book: &impl ReadSource,
    capability: &Capability,
    code: &str,
    known_at: Option<CommitSeq>,
) -> Result<(DateDay, DateDay), Fail> {
    let scope = book.read_scope(capability.holder(), capability)??;
    let at = scope.admit_whole_book(known_at)??;
    let period = scope
        .period_at(code, Some(at))??
        .ok_or_else(|| Refusal::unknown_period(code, at))?;
    let last = period
        .end
        .0
        .checked_sub(1)
        .ok_or_else(|| Fail::Internal(format!("period `{code}` ends before the first day")))?;
    Ok((period.start, DateDay(last)))
}

/// The native units a report through `last_day` covers, as [`units_named`]
/// reads each `--unit`; the book's base unit when none is named.
pub(crate) fn parse_gl_units(
    args: &Args,
    book: &impl ReadSource,
    capability: &Capability,
    known_at: Option<CommitSeq>,
    last_day: DateDay,
) -> Result<Vec<u32>, Fail> {
    let unit_codes: Vec<&str> = args
        .flag_all("--unit")
        .into_iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if unit_codes.is_empty() {
        return Ok(vec![
            book.read_scope(capability.holder(), capability)??
                .spec_at(known_at)??
                .ok_or(BookError::NoBook)?
                .base_unit
                .0,
        ]);
    }
    let historical = known_at.map(|seq| units_at_known_at(book.book(), seq));
    let unit_registry = historical
        .as_deref()
        .unwrap_or(&book.book().context().units);
    let mut units = Vec::with_capacity(unit_codes.len());
    for code in unit_codes {
        let named = units_named(book.book(), unit_registry, code, last_day);
        if named.is_empty() {
            return Err(usage(
                format!("unknown unit `{code}`"),
                "pass a registered currency/unit code such as USD",
            ));
        }
        // `EUR,EUR@v0` names the old euro twice and lists it once.
        for unit in named {
            if !units.contains(&unit.0) {
                units.push(unit.0);
            }
        }
    }
    Ok(units)
}

/// A ledger report ready to print. Every label, amount and index is resolved
/// before retention, an output file, or a success event. Native reads and
/// recipient-bound replay share this view.
pub(crate) struct LedgerPresentation {
    fields: Vec<(&'static str, Json)>,
    /// Empty for a robot, which never prints it.
    human: String,
}

pub(crate) fn general_ledger_presentation(
    out: &Out,
    book: &Book,
    gl: &fa::GeneralLedger,
) -> Result<LedgerPresentation, Fail> {
    let units = units_at_known_at(book, gl.known_at());
    let units = units.as_ref();
    let accounts_by_id: std::collections::BTreeMap<u128, _> =
        gl.accounts().iter().map(|a| (a.id, a)).collect();
    let cells: Vec<Json> = gl
        .cells()
        .iter()
        .map(|c| {
            let acc = accounts_by_id.get(&c.account_id).ok_or_else(|| {
                Fail::Internal(format!(
                    "gl cell references missing account {:032x}",
                    c.account_id
                ))
            })?;
            let unit = registered_unit_spelling(fa_money::UnitId(c.unit_id), units)?;
            let fmt = |m: i128| render_amount(Amount::new(fa_money::UnitId(c.unit_id), m), units);
            let line_count = c
                .line_end
                .checked_sub(c.line_start)
                .ok_or_else(|| Fail::Internal("gl cell has an inverted line range".into()))?;
            Ok(obj(vec![
                ("account", s(&acc.code)),
                ("account_vid", s(format!("{:032x}", c.account_id))),
                ("name", s(&acc.name)),
                (
                    "type",
                    s(AccountType(acc.account_type).name().unwrap_or("unknown")),
                ),
                ("unit", s(unit)),
                ("opening", s(fmt(c.opening)?)),
                ("debits", s(fmt(c.debits)?)),
                ("credits", s(fmt(c.credits)?)),
                ("net_change", s(fmt(c.net_change)?)),
                ("closing", s(fmt(c.closing)?)),
                ("line_count", Json::Int(i128::from(line_count))),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    let lines: Vec<Json> = gl
        .lines()
        .iter()
        .map(|line| {
            let cell = gl
                .cells()
                .get(line.cell_index as usize)
                .ok_or_else(|| Fail::Internal("gl line cell_index out of bounds".into()))?;
            let acc = accounts_by_id
                .get(&cell.account_id)
                .ok_or_else(|| Fail::Internal("gl cell account missing".into()))?;
            let bucket = gl
                .buckets()
                .get(line.bucket_index as usize)
                .ok_or_else(|| Fail::Internal("gl line bucket_index out of bounds".into()))?;
            let unit = registered_unit_spelling(fa_money::UnitId(cell.unit_id), units)?;
            let fmt =
                |m: i128| render_amount(Amount::new(fa_money::UnitId(cell.unit_id), m), units);
            Ok(obj(vec![
                ("account", s(&acc.code)),
                ("unit", s(unit)),
                ("entry_digest", s(hex(&line.entry_digest))),
                ("leg_index", Json::Int(i128::from(line.leg_index))),
                ("recorded_at", Json::Int(i128::from(line.recorded_seq))),
                ("effective_date", s(line.effective_day.render())),
                ("class", s(bucket.class.name().unwrap_or("unknown"))),
                ("reason_code", s(&bucket.reason_code)),
                ("debits", s(fmt(line.debits)?)),
                ("credits", s(fmt(line.credits)?)),
                ("running_balance", s(fmt(line.running_balance)?)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    Ok(LedgerPresentation {
        fields: vec![
            ("label", s(gl.label())),
            ("known_at", Json::Int(i128::from(gl.known_at().0))),
            ("effective_from", s(gl.effective_from().render())),
            ("effective_through", s(gl.effective_through().render())),
            ("cells", Json::Arr(cells)),
            ("lines", Json::Arr(lines)),
        ],
        human: if out.json {
            String::new()
        } else {
            ledger_text::general_ledger(gl, units)?
        },
    })
}

pub(crate) fn render_general_ledger(
    out: &Out,
    gl: &fa::GeneralLedger,
    presentation: LedgerPresentation,
    certificate: Option<&str>,
) {
    out.known_at(gl.known_at());
    out.effective(format!(
        "between:{}..{}",
        gl.effective_from(),
        gl.effective_through()
    ));
    out.event_with_certificate(
        "general_ledger",
        presentation.fields,
        &presentation.human,
        certificate,
    );
}

pub(crate) fn roll_forward_presentation(
    out: &Out,
    book: &Book,
    report: &fa::RollForward,
) -> Result<LedgerPresentation, Fail> {
    let units = units_at_known_at(book, CommitSeq(report.known_at));
    let units = units.as_ref();
    let accounts: std::collections::BTreeMap<u128, _> = report
        .accounts
        .iter()
        .map(|account| (account.id, account))
        .collect();
    let buckets: Vec<Json> = report
        .buckets
        .iter()
        .map(|bucket| {
            obj(vec![
                ("class", s(bucket.class.name().unwrap_or("unknown"))),
                ("reason_code", s(&bucket.reason_code)),
                (
                    "rule_digest",
                    bucket
                        .rule_digest
                        .as_ref()
                        .map_or(Json::Null, |digest| s(hex(digest))),
                ),
            ])
        })
        .collect();
    let rows: Vec<Json> = report
        .rows
        .iter()
        .map(|row| {
            let account = accounts
                .get(&row.account_id)
                .ok_or_else(|| Fail::Internal("roll-forward row account missing".into()))?;
            let unit = fa_money::UnitId(row.unit_id);
            let render = |mantissa| render_amount(Amount::new(unit, mantissa), units);
            let activity = row
                .activity
                .iter()
                .map(|amount| Ok(s(render(*amount)?)))
                .collect::<Result<Vec<_>, Fail>>()?;
            Ok(obj(vec![
                ("account", s(&account.code)),
                ("account_vid", s(format!("{:032x}", row.account_id))),
                ("name", s(&account.name)),
                (
                    "type",
                    s(AccountType(account.account_type)
                        .name()
                        .unwrap_or("unknown")),
                ),
                ("unit", s(registered_unit_spelling(unit, units)?)),
                ("opening", s(render(row.opening)?)),
                ("activity", Json::Arr(activity)),
                ("net_change", s(render(row.net_change)?)),
                ("closing", s(render(row.closing)?)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    Ok(LedgerPresentation {
        fields: vec![
            ("label", s(&report.label)),
            ("known_at", Json::Int(i128::from(report.known_at))),
            ("effective_from", s(report.effective_from.render())),
            ("effective_through", s(report.effective_through.render())),
            ("buckets", Json::Arr(buckets)),
            ("rows", Json::Arr(rows)),
            ("movement_count", Json::Int(report.movements.len() as i128)),
        ],
        human: if out.json {
            String::new()
        } else {
            ledger_text::roll_forward(report, units)?
        },
    })
}

pub(crate) fn render_roll_forward(
    out: &Out,
    report: &fa::RollForward,
    presentation: LedgerPresentation,
    certificate: Option<&str>,
) {
    out.known_at(CommitSeq(report.known_at));
    out.effective(format!(
        "between:{}..{}",
        report.effective_from, report.effective_through
    ));
    out.event_with_certificate(
        "roll_forward",
        presentation.fields,
        &presentation.human,
        certificate,
    );
}

/// `control` is the line that ties one account's open items to its control
/// balance; only a person's table ends with it.
pub(crate) fn aging_presentation(
    out: &Out,
    book: &impl ReadSource,
    capability: &Capability,
    aging: &fa::EffectiveDateAging,
    control: Option<&str>,
) -> Result<LedgerPresentation, Fail> {
    let units = units_at_known_at(book.book(), aging.known_at);
    let units = units.as_ref();
    let accounts: std::collections::BTreeMap<VId, fa_journal::AccountRow> = book
        .report_accounts_at(aging.known_at, capability)?
        .into_iter()
        .map(|account| (account.vid, account))
        .collect();
    if let Some(account) = aging.account
        && !accounts.contains_key(&account)
    {
        return Err(fa_journal::Refusal::unknown_account(account, aging.known_at).into());
    }
    let code_of = |vid: VId| -> Result<&str, Fail> {
        accounts
            .get(&vid)
            .map(|account| account.code.as_str())
            .ok_or_else(|| Fail::Internal(format!("aging omits account {:032x}", vid.0)))
    };
    let bands = aging
        .bands
        .iter()
        .map(|band| {
            obj(vec![
                (
                    "lower_inclusive",
                    Json::Int(i128::from(band.lower_inclusive)),
                ),
                (
                    "upper_inclusive",
                    band.upper_inclusive
                        .map_or(Json::Null, |upper| Json::Int(i128::from(upper))),
                ),
            ])
        })
        .collect();
    let items = aging
        .items
        .iter()
        .map(|aged| {
            let item = &aged.item;
            let render =
                |amount| render_amount(Amount::new(fa_money::UnitId(item.unit_id), amount), units);
            Ok(obj(vec![
                ("entry", s(format!("{:032x}", item.entry.0))),
                ("ordinal", Json::Int(i128::from(item.ordinal))),
                ("account", s(code_of(item.account)?)),
                (
                    "side",
                    s(if item.side == Side::Debit {
                        "debit"
                    } else {
                        "credit"
                    }),
                ),
                ("effective_date", s(item.effective_date.render())),
                ("recorded_at", Json::Int(i128::from(item.recorded_at.0))),
                ("original", s(render(item.original)?)),
                ("applied", s(render(item.applied)?)),
                ("applied_out", s(render(item.applied_out)?)),
                ("open", s(render(item.open)?)),
                ("age_days", Json::Int(i128::from(aged.age_days))),
                ("bucket", Json::Int(aged.bucket as i128)),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let cells = aging
        .cells
        .iter()
        .map(|cell| {
            let unit = fa_money::UnitId(cell.unit_id);
            let render = |amount| render_amount(Amount::new(unit, amount), units);
            Ok(obj(vec![
                ("account", s(code_of(cell.account)?)),
                ("unit", s(registered_unit_code(unit, units)?)),
                ("bucket", Json::Int(cell.bucket as i128)),
                ("debits", s(render(cell.amounts.debits)?)),
                ("credits", s(render(cell.amounts.credits)?)),
                ("item_count", Json::Int(i128::from(cell.amounts.item_count))),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let totals = aging
        .totals
        .iter()
        .map(|total| {
            let unit = fa_money::UnitId(total.unit_id);
            let render = |amount| render_amount(Amount::new(unit, amount), units);
            Ok(obj(vec![
                ("account", s(code_of(total.account)?)),
                ("unit", s(registered_unit_code(unit, units)?)),
                ("debits", s(render(total.amounts.debits)?)),
                ("credits", s(render(total.amounts.credits)?)),
                (
                    "item_count",
                    Json::Int(i128::from(total.amounts.item_count)),
                ),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    // The report's own selection: a saved open-items source fixes it even
    // when no --account is stated.
    let account = aging.account.map(code_of).transpose()?;
    let human = if out.json {
        String::new()
    } else {
        let mut text = ledger_text::aging(aging, &accounts, units)?;
        if let Some(control) = control {
            text.push('\n');
            text.push_str(control);
        }
        text
    };
    Ok(LedgerPresentation {
        fields: vec![
            ("account", account.map_or(Json::Null, s)),
            ("known_at", Json::Int(i128::from(aging.known_at.0))),
            ("effective_through", s(aging.effective_through.render())),
            ("bands", Json::Arr(bands)),
            ("items", Json::Arr(items)),
            ("cells", Json::Arr(cells)),
            ("totals", Json::Arr(totals)),
        ],
        human,
    })
}

pub(crate) fn render_aging(
    out: &Out,
    aging: &fa::EffectiveDateAging,
    presentation: LedgerPresentation,
    certificate: Option<&str>,
) {
    out.known_at(aging.known_at);
    out.effective(format!("as-of:{}", aging.effective_through));
    out.event_with_certificate(
        "aging",
        presentation.fields,
        &presentation.human,
        certificate,
    );
}
