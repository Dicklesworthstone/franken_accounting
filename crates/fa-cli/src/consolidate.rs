//! `fa consolidate --period <code> [--as-known-at HEAD|<seq>|<RFC3339>]`
//! or an uncertified `--branch draft:<name>|scenario:<name>` review.
//! (plan §12.3): the consolidated balance sheet and income statement of a
//! multi-entity book's legal entities, with every elimination derived from
//! journaled intercompany declarations, `OWNS` edges and account roles, the
//! noncontrolling interest, and the proof that consolidated equity equals the
//! members' equity plus the eliminations and the NCI. Nothing is posted.
//!
//! It reads every entity's stock, so it is admitted as a whole-book read
//! before anything is observed: a token carrying any scope caveat is
//! refused, never filtered.

mod multi_book;

use std::borrow::Cow;

use fa::Book;
use fa::consolidation::Consolidation;
use fa_money::{Amount, UnitId};

use crate::args::Args;
use crate::cli::{
    Ctx, Fail, Out, admit_whole_book_read, hex, known_at_read_flag, registered_unit_code,
    render_amount, statement_presentation_basis, usage,
};
use crate::json::{Json, obj, s};

const EXAMPLE: &str = "fa consolidate --period FY2026-P03 | --for FY2026|FY2026-Q1|<first>..<last> [--compare <earlier>] [--functional] [--branch trunk|draft:<name>|scenario:<name>] [--as-known-at HEAD|<seq>|<RFC3339>] [--certify] [--certificate-out <new-file>] --book <dir> --json";

fn multi_book_request(args: &Args) -> bool {
    ["--input", "--review-out", "--review", "--digest"]
        .iter()
        .any(|flag| args.flag(flag).is_some())
}

pub(crate) fn admit_member_access(ctx: &Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.switch("--include-plan")
        || args.switch("--include-sources")
        || args.switch("--include-group")
        || multi_book_request(args)
    {
        multi_book::admit_request(ctx, args)?;
    }
    Ok(())
}

pub(crate) fn consolidate_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if multi_book_request(args) {
        return multi_book::command(ctx, args);
    }
    if args.flag("--expect-run").is_some() || args.flag("--expect-input").is_some() {
        return Err(usage(
            "checking native group digests requires a member manifest",
            "fa consolidate --period <code> --input members.json --as-known-at <seq> --expect-run <run_digest> --expect-input <input_digest>",
        ));
    }
    if args.flag("--output").is_some()
        || args.switch("--include-plan")
        || args.switch("--include-sources")
        || args.switch("--include-group")
    {
        return Err(usage(
            "--output requires --input with a foreign-functional member",
            "fa consolidate --period FY2026-P03 --input members.json --output translated.bin --book <group-dir>",
        ));
    }
    if args.flag("--month-certificates").is_some() {
        return Err(usage(
            "--month-certificates certifies a range of member-book months and needs native member books",
            multi_book::RANGE_CERTIFY_HELP,
        ));
    }
    if args.flag("--approval").is_some()
        || args.flag("--certificate").is_some()
        || args.switch("--dry-run")
    {
        return Err(usage(
            "group certificate options require a native member review",
            "fa consolidate --period <code> --input locations.json --review group.review --digest <digest> --certify --dry-run",
        ));
    }
    if args.flag("--eliminations").is_some() {
        return Err(usage(
            "--eliminations requires native member books",
            "fa consolidate --period FY2026-P03 --input members.json --eliminations preview --book <group-dir>",
        ));
    }
    if args.positional.len() != 1 {
        return Err(usage(
            "fa consolidate takes no positional argument",
            EXAMPLE,
        ));
    }
    let for_raw = args.flag("--for").map(str::trim);
    if args.flag_all("--for").len() > 1 || args.flag_all("--compare").len() > 1 {
        return Err(usage("--for and --compare each name one range", EXAMPLE));
    }
    if for_raw.is_some_and(str::is_empty)
        || args
            .flag("--compare")
            .is_some_and(|raw| raw.trim().is_empty())
    {
        return Err(usage("--for and --compare need a value", EXAMPLE));
    }
    match (args.flag_all("--period").len(), for_raw) {
        (1, None) | (0, Some(_)) => {}
        _ => {
            return Err(usage(
                "name one --period <month> or one --for <fiscal year|quarter|range>",
                EXAMPLE,
            ));
        }
    }
    if args.flag("--compare").is_some() && for_raw.is_none() {
        return Err(usage(
            "--compare goes with --for",
            "fa consolidate --for FY2026 --compare FY2025 --book <dir> --json",
        ));
    }
    if let Some(raw) = args.flag("--period")
        && names_a_range(raw)
    {
        return Err(usage(
            format!("--period names one month, and {raw} is a fiscal year, quarter or range"),
            format!("fa consolidate --for {raw} [--compare <earlier>] --book <dir> --json"),
        ));
    }
    if args.flag_all("--certificate-out").len() > 1 {
        return Err(usage(
            "--certificate-out may be supplied only once",
            EXAMPLE,
        ));
    }
    let period = args.flag("--period").unwrap_or_default().to_string();
    let who = ctx.principal(args);
    let functional = args.switch("--functional");
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let capability = ctx.capability(
        args,
        if certify {
            &["read", "produce"]
        } else {
            &["read"]
        },
    )?;
    let mut requested = None;
    let mut range = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        if certify {
            fa_policy::admit_direct_write(&capability)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            admit_whole_book_read(
                book,
                &capability,
                &[fa_policy::Op::Produce],
                "consolidating the group",
            )?;
        }
        let scope = book.read_scope(who, &capability)??;
        // A fiscal year, quarter or range resolves through the book's
        // calendar as `fa statement --for` does (fa-zynl).
        if let Some(raw) = for_raw {
            let spec = scope.spec()??;
            let span = |raw: &str| -> Result<fa::ConsolidationSpan, Fail> {
                let raw = raw.trim();
                // The periods in code order: the selection's canonical form.
                let (periods, _) = crate::cli::expand_statement_selector(&spec.calendar, raw)?;
                Ok(fa::ConsolidationSpan {
                    label: raw.to_string(),
                    periods,
                })
            };
            range = Some(fa::ConsolidationRangeSelection {
                current: span(raw)?,
                comparative: args.flag("--compare").map(span).transpose()?,
            });
        }
        let resolved = known_at_read_flag(args, book, out, &capability)?;
        let (seq, _) = resolved;
        if !certify {
            scope.admit_whole_book(seq)??;
        }
        crate::cli::reject_future_whole_book_prefix(book, &capability, seq)?;
        requested = Some(resolved);
        Ok(())
    })?;
    let (known_at, requested_utc_ns) = requested
        .ok_or_else(|| Fail::Internal("consolidation known-at selector is missing".into()))?;
    if let Some(seq) = known_at {
        ctx.out.at_prefix(&book, seq);
    }
    // One month asked for with --for keeps the month's report.
    let (period, range) = match range {
        Some(range) if range.comparative.is_none() && range.current.is_month() => {
            (range.current.label, None)
        }
        range => (period, range),
    };
    if let Some(range) = range {
        // `book` still borrows `ctx.books`: pass the fields the range needs.
        return consolidate_range(
            who,
            &ctx.out,
            &ctx.files,
            args,
            &mut book,
            &capability,
            &range,
            functional,
            certify,
            known_at,
            requested_utc_ns,
        );
    }
    // Sequence certification prepares its own sources under Read and Produce.
    // Native reads and instant certificates still need their resolved prefix.
    if !functional && (!certify || requested_utc_ns.is_some()) {
        book.prepare_report_history(who, &capability, known_at)??;
    }
    let (group, functional_unit, certificate) = if certify {
        let certified = if functional {
            match requested_utc_ns {
                Some(instant) => book.certify_functional_consolidation_at_instant(
                    who,
                    &capability,
                    &period,
                    instant,
                )??,
                None => {
                    book.certify_functional_consolidation(who, &capability, &period, known_at)??
                }
            }
        } else {
            let selection = fa::ReportSelection::DeclaredConsolidation {
                period: period.clone(),
            };
            book.read_scope(who, &capability)??
                .admit_report(&selection, known_at)??;
            match requested_utc_ns {
                Some(instant) => {
                    book.certify_report_at_instant(&capability, selection, instant)??
                }
                None => {
                    book.certify_report_with_history(who, &capability, selection, known_at)??
                }
            }
        };
        ctx.out
            .time_selection(certified.certificate.time_selection.as_ref());
        match certified.report {
            fa::ReportOutput::Consolidation(group) if !functional => {
                (*group, None, Some(certified.certificate))
            }
            fa::ReportOutput::FunctionalConsolidation(report) if functional => (
                report.group,
                Some(report.base_unit),
                Some(certified.certificate),
            ),
            _ => {
                return Err(Fail::Internal(
                    "consolidation certification returned another report kind".into(),
                ));
            }
        }
    } else if functional {
        let report = book.functional_consolidation(who, &capability, &period, known_at)??;
        (report.group, Some(report.base_unit), None)
    } else {
        (
            book.consolidation(&period, known_at, &capability)??,
            None,
            None,
        )
    };
    let retained = certificate
        .as_ref()
        .map(|certificate| {
            crate::notary::retain_report_certificate(
                &mut book,
                &ctx.files,
                args,
                certificate,
                &capability,
            )
        })
        .transpose()?;
    let digest = certificate
        .as_ref()
        .map(|certificate| hex(&certificate.digest));
    render_consolidation_basis(&ctx.out, &book, &group, digest.as_deref(), functional_unit)?;
    if let (Some(certificate), Some((bytes, retained))) = (certificate.as_ref(), retained) {
        crate::notary::emit_report_certificate(&ctx.out, args, certificate, &bytes, &retained);
    }
    Ok(())
}

/// Whether `raw` names more than one period, as `--for` takes it: a fiscal
/// year (`FY2026`), a quarter (`FY2026-Q1`) or a range (`<first>..<last>`).
fn names_a_range(raw: &str) -> bool {
    raw.contains("..")
        || raw
            .strip_prefix("FY")
            .is_some_and(|rest| !rest.contains('-') || rest.contains("-Q"))
}

/// `fa consolidate --for <range> [--compare <range>]` on one book (fa-zynl):
/// each column its own run at one prefix, certified as one report.
#[allow(clippy::too_many_arguments)]
fn consolidate_range(
    who: fgdb_types::VId,
    out: &Out,
    files: &crate::cli::Files,
    args: &Args,
    book: &mut Book,
    capability: &fa_policy::Capability,
    range: &fa::ConsolidationRangeSelection,
    functional: bool,
    certify: bool,
    known_at: Option<fgdb_types::CommitSeq>,
    requested_utc_ns: Option<u64>,
) -> Result<(), Fail> {
    if !functional && (!certify || requested_utc_ns.is_some()) {
        book.prepare_report_history(who, capability, known_at)??;
    }
    let (report, certificate) = if certify {
        let selection = if functional {
            fa::ReportSelection::DeclaredFunctionalConsolidationRange(Box::new(range.clone()))
        } else {
            fa::ReportSelection::DeclaredConsolidationRange(Box::new(range.clone()))
        };
        let certified = match (functional, requested_utc_ns) {
            (true, Some(instant)) => book.certify_functional_consolidation_range_at_instant(
                who, capability, range, instant,
            )??,
            (true, None) => {
                book.certify_report_with_history(who, capability, selection, known_at)??
            }
            (false, instant) => {
                book.read_scope(who, capability)??
                    .admit_report(&selection, known_at)??;
                match instant {
                    Some(instant) => {
                        book.certify_report_at_instant(capability, selection, instant)??
                    }
                    None => {
                        book.certify_report_with_history(who, capability, selection, known_at)??
                    }
                }
            }
        };
        out.time_selection(certified.certificate.time_selection.as_ref());
        let fa::ReportOutput::ConsolidationRange(report) = certified.report else {
            return Err(Fail::Internal(
                "range consolidation certification returned another report kind".into(),
            ));
        };
        (*report, Some(certified.certificate))
    } else {
        (
            book.consolidation_range(who, capability, range, functional, known_at)??,
            None,
        )
    };
    let retained = certificate
        .as_ref()
        .map(|certificate| {
            crate::notary::retain_report_certificate(book, files, args, certificate, capability)
        })
        .transpose()?;
    let digest = certificate
        .as_ref()
        .map(|certificate| hex(&certificate.digest));
    render_consolidation_range(out, book, &report, digest.as_deref())?;
    if let (Some(certificate), Some((bytes, retained))) = (certificate.as_ref(), retained) {
        crate::notary::emit_report_certificate(out, args, certificate, &bytes, &retained);
    }
    Ok(())
}

/// A group report over a range (fa-zynl): the current column as the month's
/// event, with the periods it folds and, when asked for, the comparative
/// column's own run beside it.
pub(crate) fn render_consolidation_range(
    out: &Out,
    book: &Book,
    report: &fa::ConsolidationRange,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let mut view = consolidation_view(
        book,
        &report.current.group,
        report.base_unit,
        None,
        None,
        None,
    )?;
    if let Some(comparative) = &report.comparative {
        view.compare_with(
            &comparative.group.period,
            consolidation_view(book, &comparative.group, report.base_unit, None, None, None)?,
        );
    }
    view.emit(out, book, report.known_at(), certificate, None);
    Ok(())
}

/// The `consolidation_run` event of one consolidation, with its certificate's
/// digest when it is certified; `fa replay` renders a replayed run here too.
pub(crate) fn render_consolidation(
    out: &Out,
    book: &Book,
    group: &Consolidation,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    render_consolidation_basis(out, book, group, certificate, None)
}

pub(crate) fn render_functional_consolidation(
    out: &Out,
    book: &Book,
    report: &fa::FunctionalConsolidation,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    render_consolidation_basis(
        out,
        book,
        &report.group,
        certificate,
        Some(report.base_unit),
    )
}

fn render_consolidation_basis(
    out: &Out,
    book: &Book,
    group: &Consolidation,
    certificate: Option<&str>,
    functional_unit: Option<UnitId>,
) -> Result<(), Fail> {
    let view = consolidation_view(book, group, functional_unit, None, None, None)?;
    view.emit(out, book, group.known_at, certificate, None);
    Ok(())
}

struct ConsolidationView {
    fields: Vec<(&'static str, Json)>,
    human: Vec<String>,
    // Emit supplemental data after the v1 review is captured so its existing
    // canonical bytes survive. A group certificate binds the review and both
    // regenerated journal digests independently.
    reporting_journal: Json,
    group_certificate: Json,
    // fa-zynl: the income statement's periods, a range of member books' own
    // month runs and, for a range report, its comparative column; none is
    // part of a v1 review's bytes.
    periods: Json,
    month_runs: Json,
    comparative: Json,
    // fa-bfrg: a range of member books certified from its months'
    // certificates, null otherwise.
    range_certificate: Json,
    // fa-y8ou: the commands that take a group report on to its certificate,
    // the next first, as `next_actions` and below the human text.
    next: Vec<(String, String)>,
}

impl ConsolidationView {
    /// Put `column`, the report of `period`, beside this one as its
    /// comparative column: its own run, its periods and, for member books,
    /// its months' runs.
    fn compare_with(&mut self, period: &str, column: ConsolidationView) {
        const COLUMN: [&str; 8] = [
            "period",
            "effective_through",
            "run_digest",
            "eliminations",
            "income_eliminations",
            "equity",
            "balance_sheet",
            "income_statement",
        ];
        let mut fields: Vec<_> = column
            .fields
            .into_iter()
            .filter(|(key, _)| COLUMN.contains(key))
            .collect();
        fields.insert(1, ("periods", column.periods));
        fields.push(("month_runs", column.month_runs));
        self.human.push(format!("compared with {period}:"));
        self.human.extend(column.human);
        self.comparative = obj(fields);
    }

    fn emit(
        mut self,
        out: &Out,
        book: &Book,
        at: fgdb_types::CommitSeq,
        certificate: Option<&str>,
        review: Option<(&str, bool)>,
    ) {
        out.at_prefix(book, at);
        if let Some((digest, verified)) = review {
            let action = if verified {
                "verified against source books"
            } else {
                "exported"
            };
            self.human
                .push(format!("  consolidation review {action} (digest {digest})"));
        }
        self.fields.extend([
            ("reporting_journal", self.reporting_journal),
            ("group_certificate", self.group_certificate),
            ("periods", self.periods),
            ("month_runs", self.month_runs),
            ("comparative", self.comparative),
            ("range_certificate", self.range_certificate),
            (
                "review_digest",
                review.map_or(Json::Null, |(digest, _)| s(digest)),
            ),
            (
                "review_verified",
                review.map_or(Json::Null, |(_, verified)| Json::Bool(verified)),
            ),
        ]);
        self.human.extend(
            self.next
                .iter()
                .map(|(command, why)| format!("`{command}`: {why}")),
        );
        out.event_with_certificate_and_actions(
            "consolidation_run",
            self.fields,
            &self.human.join("\n"),
            certificate,
            &self.next,
        );
    }
}

/// Native member sources are loaded under each book's current authority.
/// This review reports their exact snapshot vector and mappings; it is not
/// represented as the single-book certificate or as permission to post.
fn native_view(
    book: &Book,
    report: &fa::consolidation::native_multi_book::NativeMultiBookConsolidation,
    member_times: &std::collections::BTreeMap<fa_model::Id128, fa::InstantSelection>,
    journal: Option<&multi_book::JournalView>,
) -> Result<ConsolidationView, Fail> {
    consolidation_view(
        book,
        &report.group,
        Some(report.base_unit),
        Some(report),
        Some(member_times),
        journal,
    )
}

/// A range of member books (fa-zynl): the run of the range's last month (its
/// balance sheet, equity, sources and translations), with the income
/// statement and its eliminations summed over the months. Each month's own
/// run translated it at that month's rates and the range never translates
/// again, so the minority's share is the sum of the months' rounded shares.
fn native_range_view(
    book: &Book,
    report: &fa::consolidation::native_multi_book::NativeMultiBookConsolidation,
    member_times: &std::collections::BTreeMap<fa_model::Id128, fa::InstantSelection>,
    label: &str,
    months: &[multi_book::MonthRun],
) -> Result<ConsolidationView, Fail> {
    let mut group = report.group.clone();
    group.period = label.to_string();
    group.run.income_statement = sum_statements(label, months)?;
    group.run.income_eliminations = sum_eliminations(months)?;
    let mut view = consolidation_view(
        book,
        &group,
        Some(report.base_unit),
        Some(report),
        Some(member_times),
        None,
    )?;
    let mut runs = Vec::with_capacity(months.len());
    for month in months {
        view.human.push(format!(
            "  month {}: run {} (input {}) at sequence {}",
            month.period,
            hex(&month.run_digest.0),
            hex(&month.input_digest.0),
            month.known_at.0,
        ));
        runs.push(obj(vec![
            ("period", s(&month.period)),
            ("known_at", Json::Int(i128::from(month.known_at.0))),
            ("run_digest", s(hex(&month.run_digest.0))),
            ("input_digest", s(hex(&month.input_digest.0))),
        ]));
    }
    view.month_runs = Json::Arr(runs);
    Ok(view)
}

/// A range of member books' certificate operation (fa-bfrg): the
/// `range_certificate` object, its human lines and the commands after it.
struct RangeCertified {
    certificate: Json,
    human: Vec<String>,
    next: Vec<(String, String)>,
}

/// `fa consolidate --for <months> [--compare <months>] --input` (fa-zynl):
/// each column is the sum of its months, read beside the other. With
/// `--month-certificates`, `certified` is the range's certificate (fa-bfrg).
fn render_member_range(
    out: &Out,
    book: &Book,
    current: multi_book::RangeColumn<'_>,
    comparative: Option<multi_book::RangeColumn<'_>>,
    certified: Option<RangeCertified>,
) -> Result<(), Fail> {
    let at = current.report.group.known_at;
    let mut view = native_range_view(
        book,
        current.report,
        current.member_times,
        current.label,
        current.months,
    )?;
    if let Some(column) = comparative {
        view.compare_with(
            column.label,
            native_range_view(
                book,
                column.report,
                column.member_times,
                column.label,
                column.months,
            )?,
        );
    }
    if let Some(certified) = certified {
        view.range_certificate = certified.certificate;
        view.human.extend(certified.human);
        view.next = certified.next;
    }
    view.emit(out, book, at, None, None);
    Ok(())
}

fn range_overflow() -> Fail {
    Fail::Internal("a range of member books overflows an exact amount".into())
}

/// The months' income statements as one column over their days: each line
/// is the sum of its months, under the one definition all of them used.
fn sum_statements(label: &str, months: &[multi_book::MonthRun]) -> Result<fa::Statement, Fail> {
    let (Some(first), Some(last)) = (months.first(), months.last()) else {
        return Err(Fail::Internal(
            "a range of member books has no month".into(),
        ));
    };
    let mut sum = last.income_statement.clone();
    let mut periods = Vec::new();
    // The quantity units the range leaves out: each unit any month leaves
    // out, with its legs over the months. A month that cannot say what it
    // left out leaves the range unable to say.
    let mut left_out = Some(std::collections::BTreeMap::<String, u64>::new());
    for month in months {
        let statement = &month.income_statement;
        if statement.definition_digest != sum.definition_digest {
            return Err(usage(
                format!(
                    "the group's income statement definition of {} is not the one of {}, so {label} has no single income statement",
                    month.period, last.period
                ),
                "consolidate each month with --period <month>",
            ));
        }
        left_out = match (left_out, &statement.excluded_quantity_units) {
            (Some(mut units), Some(month_units)) => {
                for unit in month_units {
                    let legs = units.entry(unit.unit.clone()).or_insert(0);
                    *legs = legs.checked_add(unit.legs).ok_or_else(range_overflow)?;
                }
                Some(units)
            }
            _ => None,
        };
        let [column] = statement.columns.as_slice() else {
            return Err(Fail::Internal(format!(
                "the income statement of {} has {} columns",
                month.period,
                statement.columns.len()
            )));
        };
        periods.extend(column.periods.iter().cloned());
        // Every line of every month is in the sum: none may be left out.
        if let Some(line) = statement.lines.iter().find(|line| {
            !sum.lines
                .iter()
                .any(|kept| kept.code == line.code && kept.unit_id == line.unit_id)
        }) {
            return Err(Fail::Internal(format!(
                "income statement line {} of {} is not a line of {}",
                line.code, month.period, last.period
            )));
        }
    }
    let effective_from = first
        .income_statement
        .columns
        .first()
        .and_then(|column| column.effective_from);
    let [column] = sum.columns.as_mut_slice() else {
        return Err(Fail::Internal(
            "the last month's income statement has no single column".into(),
        ));
    };
    column.label = label.to_string();
    column.periods = periods;
    column.effective_from = effective_from;
    sum.excluded_quantity_units = left_out.map(|units| {
        units
            .into_iter()
            .map(|(unit, legs)| fa::ExcludedQuantityUnit {
                column: label.to_string(),
                unit,
                legs,
            })
            .collect()
    });
    for line in &mut sum.lines {
        let mut total: i128 = 0;
        for month in months {
            let amount = month
                .income_statement
                .lines
                .iter()
                .find(|other| other.code == line.code && other.unit_id == line.unit_id)
                .map_or(Ok(0), |other| match other.amounts.as_slice() {
                    [amount] => Ok(*amount),
                    _ => Err(Fail::Internal(format!(
                        "income statement line {} of {} has no single amount",
                        other.code, month.period
                    ))),
                })?;
            total = total.checked_add(amount).ok_or_else(range_overflow)?;
        }
        line.amounts = vec![total];
    }
    Ok(sum)
}

/// The months' income eliminations, entry by entry (code, unit and
/// description, which names the stake) and leg by leg, in the order they
/// first occur.
fn sum_eliminations(
    months: &[multi_book::MonthRun],
) -> Result<Vec<fa::consolidation::EliminationEntry>, Fail> {
    let mut sum: Vec<fa::consolidation::EliminationEntry> = Vec::new();
    for entry in months.iter().flat_map(|month| &month.income_eliminations) {
        let index = if let Some(index) = sum.iter().position(|kept| {
            kept.code == entry.code
                && kept.unit_id == entry.unit_id
                && kept.description == entry.description
        }) {
            index
        } else {
            sum.push(fa::consolidation::EliminationEntry {
                code: entry.code.clone(),
                description: entry.description.clone(),
                unit_id: entry.unit_id,
                legs: Vec::new(),
            });
            sum.len() - 1
        };
        let legs = &mut sum[index].legs;
        for leg in &entry.legs {
            if let Some(kept) = legs.iter_mut().find(|kept| {
                kept.entity_id == leg.entity_id
                    && kept.account_id == leg.account_id
                    && kept.unit_id == leg.unit_id
            }) {
                kept.debits = kept
                    .debits
                    .checked_add(leg.debits)
                    .ok_or_else(range_overflow)?;
                kept.credits = kept
                    .credits
                    .checked_add(leg.credits)
                    .ok_or_else(range_overflow)?;
            } else {
                legs.push(leg.clone());
            }
        }
    }
    Ok(sum)
}

fn consolidation_view(
    book: &Book,
    group: &Consolidation,
    functional_unit: Option<UnitId>,
    native: Option<&fa::consolidation::native_multi_book::NativeMultiBookConsolidation>,
    member_times: Option<&std::collections::BTreeMap<fa_model::Id128, fa::InstantSelection>>,
    journal: Option<&multi_book::JournalView>,
) -> Result<ConsolidationView, Fail> {
    let units = crate::cli::units_at_known_at(book, group.known_at);
    let units = units.as_ref();
    let money =
        |unit: u32, mantissa: i128| render_amount(Amount::new(UnitId(unit), mantissa), units);
    let account_code = |id: u128| {
        group
            .accounts
            .get(&id)
            .map_or_else(|| format!("{id:032x}"), |(code, _)| code.clone())
    };
    let entity_code = |id| group.entity_codes.get(&id).cloned().unwrap_or_default();
    let run_digest = native.map_or(&group.run_digest, |report| &report.run_digest.0);
    let translated = native.is_some_and(|report| !report.translations.is_empty());

    let mut human = vec![format!(
        "consolidation of {} entities for {} through {} at sequence {} (NCI under {}; run {})",
        group.members.len(),
        group.period,
        group.effective_through.render(),
        group.known_at.0,
        group.rounding_law.name(),
        hex(run_digest),
    )];
    let members: Vec<Json> = group
        .members
        .iter()
        .map(|m| {
            human.push(format!(
                "  {:<12} {}{}",
                m.code,
                m.name,
                match (&m.parent, m.ownership_bps) {
                    (Some(parent), Some(bps)) => format!("  (owned {bps} bps by {parent})"),
                    _ => String::new(),
                }
            ));
            obj(vec![
                ("code", s(&m.code)),
                ("name", s(&m.name)),
                ("parent", m.parent.as_ref().map_or(Json::Null, s)),
                (
                    "ownership_bps",
                    m.ownership_bps
                        .map_or(Json::Null, |bps| Json::Int(i128::from(bps))),
                ),
            ])
        })
        .collect();

    let mut render =
        |title: &str, list: &[fa::consolidation::EliminationEntry]| -> Result<Json, Fail> {
            human.push(title.to_string());
            let mut out = Vec::with_capacity(list.len());
            for elimination in list {
                human.push(format!("{}: {}", elimination.code, elimination.description));
                let mut legs = Vec::with_capacity(elimination.legs.len());
                for leg in &elimination.legs {
                    let debits = money(leg.unit_id, leg.debits)?;
                    let credits = money(leg.unit_id, leg.credits)?;
                    human.push(format!(
                        "  {:<12} {:<12} Dr {:>20}  Cr {:>20}",
                        entity_code(leg.entity_id),
                        account_code(leg.account_id),
                        debits,
                        credits
                    ));
                    legs.push(obj(vec![
                        ("entity", s(entity_code(leg.entity_id))),
                        ("account", s(format!("{:032x}", leg.account_id))),
                        ("code", s(account_code(leg.account_id))),
                        ("debits", s(debits)),
                        ("credits", s(credits)),
                    ]));
                }
                out.push(obj(vec![
                    ("code", s(&elimination.code)),
                    ("description", s(&elimination.description)),
                    (
                        "unit",
                        s(registered_unit_code(UnitId(elimination.unit_id), units)?),
                    ),
                    ("legs", Json::Arr(legs)),
                ]));
            }
            Ok(Json::Arr(out))
        };
    let eliminations = render(
        "balance sheet eliminations (from each member's stock):",
        &group.run.eliminations,
    )?;
    let income_eliminations = render(
        "income statement eliminations (from each member's activity in the period):",
        &group.run.income_eliminations,
    )?;
    let mut reporting_journal = Json::Null;
    let elimination_journal = if let Some(view) = journal {
        let translated = render(
            "change in translated member balances including CTA:",
            view.reporting.entries(),
        )?;
        let reporting_digest = hex(&view.reporting.digest().0);
        reporting_journal = obj(vec![
            ("digest", s(&reporting_digest)),
            (
                "previous_run_digest",
                view.reporting
                    .previous_run_digest()
                    .map_or(Json::Null, |oid| s(hex(&oid.0))),
            ),
            ("entries", translated),
        ]);
        let entries = render("change in cumulative eliminations:", view.journal.entries())?;
        human.push(format!("  translation journal {reporting_digest}"));
        let digest = hex(&view.journal.digest().0);
        let previous = view.journal.previous_run_digest().map(|oid| hex(&oid.0));
        human.push(format!(
            "  journal {digest} from {}",
            previous.as_deref().unwrap_or("zero opening")
        ));
        let receipt = view.receipt.as_ref();
        let document = receipt
            .map(|record| record.oid)
            .or_else(|| view.review.map(|(oid, _)| oid));
        if let Some(record) = receipt {
            human.push(format!(
                "  Workpaper D:{} retained at sequence {}",
                hex(&record.oid.0),
                record.recorded_at.0
            ));
        }
        if let Some((oid, review)) = view.review {
            human.push(format!(
                "  verified Workpaper D:{} reviewed by {:032x} at sequence {}",
                hex(&oid.0),
                review.reviewer.0,
                review.reviewed_at.0
            ));
        }
        obj(vec![
            ("digest", s(digest)),
            ("previous_run_digest", previous.map_or(Json::Null, s)),
            ("entries", entries),
            (
                "document",
                document.map_or(Json::Null, |oid| s(hex(&oid.0))),
            ),
            (
                "recorded_at",
                receipt.map_or(Json::Null, |record| {
                    Json::Int(i128::from(record.recorded_at.0))
                }),
            ),
            (
                "already_recorded",
                receipt.map_or(Json::Null, |record| Json::Bool(record.already_recorded)),
            ),
            (
                "reviewer",
                view.review.map_or(Json::Null, |(_, review)| {
                    s(format!("{:032x}", review.reviewer.0))
                }),
            ),
            (
                "reviewed_at",
                view.review.map_or(Json::Null, |(_, review)| {
                    Json::Int(i128::from(review.reviewed_at.0))
                }),
            ),
        ])
    } else {
        Json::Null
    };

    let mut equity = Vec::with_capacity(group.run.equity_reconciliations.len());
    for eq in &group.run.equity_reconciliations {
        let m = |v| money(eq.unit_id, v);
        human.push(format!(
            "equity: parent {} + subsidiaries {} + eliminations {} + NCI {} = consolidated {} (controlling {})",
            m(eq.parent_total_equity)?,
            m(eq.subsidiaries_total_equity)?,
            m(eq.equity_eliminations)?,
            m(eq.non_controlling_interest_equity)?,
            m(eq.consolidated_total_equity)?,
            m(eq.controlling_interest_equity)?,
        ));
        equity.push(obj(vec![
            ("unit", s(registered_unit_code(UnitId(eq.unit_id), units)?)),
            ("parent_total_equity", s(m(eq.parent_total_equity)?)),
            (
                "subsidiaries_total_equity",
                s(m(eq.subsidiaries_total_equity)?),
            ),
            ("equity_eliminations", s(m(eq.equity_eliminations)?)),
            (
                "non_controlling_interest_equity",
                s(m(eq.non_controlling_interest_equity)?),
            ),
            (
                "controlling_interest_equity",
                s(m(eq.controlling_interest_equity)?),
            ),
            (
                "consolidated_total_equity",
                s(m(eq.consolidated_total_equity)?),
            ),
        ]));
    }

    let mut statement = |statement: &fa::Statement| -> Result<Json, Fail> {
        let (fields, text) =
            statement_presentation_basis(statement, units, functional_unit.is_some())?;
        human.push(text);
        Ok(obj(fields
            .into_iter()
            .map(|(key, value)| match key {
                "scope" => (
                    key,
                    s(if translated {
                        "multi-book-current-rate-consolidated"
                    } else if native.is_some() {
                        "multi-book-functional-consolidated"
                    } else if functional_unit.is_some() {
                        "multi-entity-book-functional-consolidated"
                    } else {
                        "multi-entity-book-consolidated"
                    }),
                ),
                "valuation_basis" if translated => (key, s("retained-current-rate")),
                _ => (key, value),
            })
            .collect()))
    };
    let balance_sheet = statement(&group.run.balance_sheet)?;
    let income_statement = statement(&group.run.income_statement)?;

    let mut fields = vec![
        ("period", s(&group.period)),
        ("known_at", Json::Int(i128::from(group.known_at.0))),
        ("effective_through", s(group.effective_through.render())),
        ("rounding_law", s(group.rounding_law.name())),
        ("run_digest", s(hex(run_digest))),
        ("members", Json::Arr(members)),
        ("eliminations", eliminations),
        ("income_eliminations", income_eliminations),
        ("equity", Json::Arr(equity)),
        ("balance_sheet", balance_sheet),
        ("income_statement", income_statement),
    ];
    // The periods the income statement folds: the month alone, or a range's
    // (fa-zynl). Emitted after a native review captures `fields`.
    let periods = Json::Arr(
        group
            .run
            .income_statement
            .columns
            .first()
            .map(|column| column.periods.iter().map(s).collect())
            .unwrap_or_default(),
    );
    // The event declares all three fields (nullable), so native mode carries
    // them too, as its statements do: no shared unit, native amounts.
    match functional_unit {
        Some(base_unit) => fields.extend([
            ("functional", Json::Bool(true)),
            ("base_unit", s(registered_unit_code(base_unit, units)?)),
            (
                "valuation_basis",
                s(if translated {
                    "retained-current-rate"
                } else {
                    "retained-base-amounts"
                }),
            ),
        ]),
        None => fields.extend([
            ("functional", Json::Bool(false)),
            ("base_unit", Json::Null),
            ("valuation_basis", s("native-amounts")),
        ]),
    }
    let member_sources = if let Some(report) = native {
        let mut bindings: Vec<_> = report.members.iter().collect();
        bindings.sort_by_key(|binding| entity_code(binding.entity_id));
        Json::Arr(
            bindings
                .into_iter()
                .map(|binding| {
                    let snapshot = &binding.snapshot;
                    let entity = entity_code(binding.entity_id);
                    human.push(format!(
                        "  source {entity}: book {} at {} for {} (mapping v{}; source {})",
                        snapshot.book_id.to_hex(),
                        snapshot.known_at,
                        snapshot.period,
                        binding.mapping.version,
                        hex(&snapshot.source_digest.0),
                    ));
                    let time = member_times.and_then(|times| times.get(&snapshot.book_id));
                    if let Some(time) = time {
                        human.push(format!(
                            "    as known at {} ({}; {})",
                            fa_time::UtcInstant::from_unix_ns(time.resolution.requested_utc_ns),
                            time.resolution.precision_grade(),
                            time.resolution.source_grade(),
                        ));
                    }
                    let mut mapping: Vec<_> = binding.mapping.entries.iter().collect();
                    mapping.sort_by_key(|entry| entry.source_account_id);
                    obj(vec![
                        ("entity", s(entity)),
                        ("book_id", s(snapshot.book_id.to_hex())),
                        ("branch_id", s(snapshot.branch_id.to_hex())),
                        ("known_at", Json::Int(i128::from(snapshot.known_at))),
                        (
                            "time_evidence",
                            time.map_or(Json::Null, crate::cli::time_selection_json),
                        ),
                        ("period", s(&snapshot.period)),
                        ("effective_from", s(snapshot.effective_from.render())),
                        ("effective_through", s(snapshot.effective_through.render())),
                        ("source_digest", s(hex(&snapshot.source_digest.0))),
                        (
                            "mapping_version",
                            Json::Int(i128::from(binding.mapping.version)),
                        ),
                        (
                            "account_mapping",
                            Json::Arr(
                                mapping
                                    .into_iter()
                                    .map(|entry| {
                                        obj(vec![
                                            (
                                                "source_account",
                                                s(format!("{:032x}", entry.source_account_id)),
                                            ),
                                            (
                                                "group_account",
                                                s(format!("{:032x}", entry.group_account_id)),
                                            ),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                    ])
                })
                .collect(),
        )
    } else {
        Json::Null
    };
    let group_adjustments = native
        .and_then(|report| report.group_adjustments.as_ref())
        .map_or(Json::Null, |snapshot| {
            human.push(format!(
                "  approved group adjustments: book {} at {} for {} (source {})",
                snapshot.book_id.to_hex(),
                snapshot.known_at,
                snapshot.period,
                hex(&snapshot.source_digest.0),
            ));
            obj(vec![
                ("book_id", s(snapshot.book_id.to_hex())),
                ("branch_id", s(snapshot.branch_id.to_hex())),
                ("known_at", Json::Int(i128::from(snapshot.known_at))),
                ("period", s(&snapshot.period)),
                ("effective_from", s(snapshot.effective_from.render())),
                ("effective_through", s(snapshot.effective_through.render())),
                ("source_digest", s(hex(&snapshot.source_digest.0))),
            ])
        });
    let member_translations = if let Some(report) = native {
        let (translations, descriptions) = native_translation_presentation(units, report)?;
        human.extend(descriptions);
        translations
    } else {
        Json::Null
    };
    let intercompany_pairs = native_intercompany_presentation(units, native, &mut human)?;
    let artifact = native.and_then(|report| report.translation_artifact.as_ref());
    if let Some(run) = artifact {
        human.push(format!(
            "  Check the exported translation with fa-verify multi-book <file> --expect-run-digest {} --expect-input-digest {} --expect-plan-digest {}",
            hex(&run.run_digest.0),
            hex(&run.source_input_digest.0),
            hex(&run.translation_plan_digest.0),
        ));
    }
    let ownership_bindings = native.map_or(Json::Null, |report| {
        Json::Arr(
            report
                .ownership
                .iter()
                .map(|binding| {
                    human.push(format!(
                        "  investment binding: {} -> {} ({} bps) uses {}",
                        binding.parent,
                        binding.subsidiary,
                        binding.ownership_bps,
                        binding.investment_account,
                    ));
                    obj(vec![
                        ("parent", s(&binding.parent)),
                        ("subsidiary", s(&binding.subsidiary)),
                        (
                            "ownership_bps",
                            Json::Int(i128::from(binding.ownership_bps)),
                        ),
                        ("investment_account", s(&binding.investment_account)),
                    ])
                })
                .collect(),
        )
    });
    fields.extend([
        ("multi_book", Json::Bool(native.is_some())),
        (
            "input_digest",
            native.map_or(Json::Null, |report| s(hex(&report.input_digest.0))),
        ),
        ("member_sources", member_sources),
        ("group_adjustments", group_adjustments),
        ("member_translations", member_translations),
        ("intercompany_pairs", intercompany_pairs),
        ("ownership_bindings", ownership_bindings),
        (
            "translation_run_digest",
            artifact.map_or(Json::Null, |run| s(hex(&run.run_digest.0))),
        ),
        (
            "translation_source_input_digest",
            artifact.map_or(Json::Null, |run| s(hex(&run.source_input_digest.0))),
        ),
        (
            "translation_plan_digest",
            artifact.map_or(Json::Null, |run| s(hex(&run.translation_plan_digest.0))),
        ),
        ("elimination_journal", elimination_journal),
    ]);
    Ok(ConsolidationView {
        fields,
        human,
        reporting_journal,
        group_certificate: Json::Null,
        periods,
        month_runs: Json::Null,
        comparative: Json::Null,
        range_certificate: Json::Null,
        next: Vec::new(),
    })
}

fn native_intercompany_presentation(
    units: &fa_money::UnitRegistry,
    native: Option<&fa::consolidation::native_multi_book::NativeMultiBookConsolidation>,
    human: &mut Vec<String>,
) -> Result<Json, Fail> {
    let Some(report) = native else {
        return Ok(Json::Null);
    };
    let mut pairs = Vec::with_capacity(report.intercompany.len());
    for pair in &report.intercompany {
        let kind = match pair.kind {
            fa::consolidation::native_multi_book::IntercompanyPairKind::ReciprocalReceivablePayable => {
                "receivable_payable"
            }
            fa::consolidation::native_multi_book::IntercompanyPairKind::ReciprocalRevenueExpense => {
                "revenue_expense"
            }
        };
        human.push(format!(
            "intercompany selection {} ({kind}):",
            pair.pair_key
        ));
        let mut endpoint =
            |side: &str,
             contribution: &fa::consolidation::native_multi_book::NativeIntercompanyContribution|
             -> Result<Json, Fail> {
                let stock = render_amount(
                    Amount::new(contribution.functional_unit, contribution.stock_net),
                    units,
                )?;
                let activity = render_amount(
                    Amount::new(contribution.functional_unit, contribution.income_net),
                    units,
                )?;
                let entry = format!("{:032x}", contribution.entry.vid.0);
                human.push(format!(
                    "  {side}: {} {} entry {} leg {}; ending stock {}; period activity {}",
                    contribution.entity_code,
                    contribution.account_code,
                    entry,
                    contribution.leg_ordinal,
                    stock,
                    activity,
                ));
                human.push(format!(
                    "    book {}; entry digest {}; source {}",
                    contribution.book_id.to_hex(),
                    hex(&contribution.entry.entry_digest),
                    hex(&contribution.source_digest.0),
                ));
                let closing = match &contribution.closing {
                    Some(closing) => {
                        let closed = render_amount(
                            Amount::new(contribution.functional_unit, closing.closed_net),
                            units,
                        )?;
                        let current = render_amount(
                            Amount::new(contribution.functional_unit, closing.current_closed_net),
                            units,
                        )?;
                        human.push(format!(
                            "    carried in retained earnings {}: {}; current income closed {}",
                            closing.retained_earnings_account, closed, current,
                        ));
                        obj(vec![
                            ("retained_earnings_account", s(&closing.retained_earnings_account)),
                            ("closed_net", s(closed)),
                            ("current_closed_net", s(current)),
                        ])
                    }
                    None => Json::Null,
                };
                Ok(obj(vec![
                    ("book_id", s(contribution.book_id.to_hex())),
                    ("entity", s(&contribution.entity_code)),
                    ("entry", s(entry)),
                    ("entry_digest", s(hex(&contribution.entry.entry_digest))),
                    ("leg", Json::Int(i128::from(contribution.leg_ordinal))),
                    ("account", s(&contribution.account_code)),
                    (
                        "functional_unit",
                        s(registered_unit_code(contribution.functional_unit, units)?),
                    ),
                    ("stock_net", s(stock)),
                    ("income_net", s(activity)),
                    ("closing", closing),
                    ("source_digest", s(hex(&contribution.source_digest.0))),
                ]))
            };
        let left = endpoint("left", &pair.left)?;
        let right = endpoint("right", &pair.right)?;
        pairs.push(obj(vec![
            ("pair_key", s(&pair.pair_key)),
            ("kind", s(kind)),
            ("left", left),
            ("right", right),
        ]));
    }
    Ok(Json::Arr(pairs))
}

fn native_translation_presentation(
    units: &fa_money::UnitRegistry,
    report: &fa::consolidation::native_multi_book::NativeMultiBookConsolidation,
) -> Result<(Json, Vec<String>), Fail> {
    use fa_registers::TranslationItemKind;

    let mut translations: Vec<_> = report.translations.iter().collect();
    translations.sort_by(|left, right| left.entity_code.cmp(&right.entity_code));
    let mut rows = Vec::with_capacity(translations.len());
    let mut human = Vec::new();
    for translation in translations {
        let statement = &translation.result.statement;
        let money = |amount| render_amount(Amount::new(statement.reporting_unit, amount), units);
        let functional_unit = registered_unit_code(statement.functional_unit, units)?;
        let reporting_unit = registered_unit_code(statement.reporting_unit, units)?;
        let schedule = &statement.cta_schedule;
        human.push(format!(
            "  translation {}: {functional_unit} to {reporting_unit}; income {}; retained earnings {} -> {}; CTA {} -> {}",
            translation.entity_code,
            money(statement.translated_net_income_reporting)?,
            money(statement.prior_retained_earnings_reporting)?,
            money(statement.ending_retained_earnings_reporting)?,
            money(schedule.prior_cumulative_cta_credit)?,
            money(schedule.ending_cumulative_cta_credit)?,
        ));
        human.push(format!(
            "    CTA movement {} = opening net assets {} + income spread {} + equity/dividend spread {}; close {}; average {}",
            money(schedule.delta_cta_credit)?,
            money(schedule.opening_net_assets_retranslation)?,
            money(schedule.period_net_income_spread)?,
            money(schedule.equity_and_dividend_spread)?,
            hex(&translation.closing_rate.0),
            hex(&translation.average_rate.0),
        ));
        let mut lines = Vec::with_capacity(statement.lines.len());
        for line in &statement.lines {
            let (kind, historical_date) = match line.kind {
                TranslationItemKind::Asset => ("asset", None),
                TranslationItemKind::Liability => ("liability", None),
                TranslationItemKind::ContributedEquity { originating_date } => {
                    ("contributed_equity", Some(originating_date))
                }
                TranslationItemKind::Revenue => ("revenue", None),
                TranslationItemKind::Expense => ("expense", None),
                TranslationItemKind::Dividend { declaration_date } => {
                    ("dividend", Some(declaration_date))
                }
            };
            let fields = vec![
                ("account", s(format!("{:032x}", line.account.0))),
                ("kind", s(kind)),
                (
                    "side",
                    s(match line.side {
                        fa_money::Side::Debit => "debit",
                        fa_money::Side::Credit => "credit",
                    }),
                ),
                (
                    "historical_date",
                    historical_date.map_or(Json::Null, |date| s(date.render())),
                ),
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
                // The recorded group-transaction amount the line takes instead
                // of the rate's conversion (fa-zx30); null on a line translated
                // at its rate. Every line carries it, as its shape requires.
                (
                    "transaction_amount_source",
                    line.transaction_evidence
                        .map_or(Json::Null, |evidence| s(hex(&evidence))),
                ),
            ];
            lines.push(obj(fields));
        }
        rows.push(obj(vec![
            ("entity", s(&translation.entity_code)),
            ("book_id", s(translation.book_id.to_hex())),
            ("functional_unit", s(functional_unit)),
            ("reporting_unit", s(reporting_unit)),
            (
                "retained_earnings_account",
                s(&translation.retained_earnings_account),
            ),
            ("cta_account", s(&translation.cta_account)),
            ("closing_rate", s(hex(&translation.closing_rate.0))),
            ("average_rate", s(hex(&translation.average_rate.0))),
            (
                "historical_rates",
                Json::Arr(
                    translation
                        .historical_rates
                        .iter()
                        .map(|oid| s(hex(&oid.0)))
                        .collect(),
                ),
            ),
            ("translation_digest", s(hex(&statement.certificate_digest))),
            (
                "translated_net_income",
                s(money(statement.translated_net_income_reporting)?),
            ),
            (
                "prior_retained_earnings",
                s(money(statement.prior_retained_earnings_reporting)?),
            ),
            (
                "ending_retained_earnings",
                s(money(statement.ending_retained_earnings_reporting)?),
            ),
            ("lines", Json::Arr(lines)),
            (
                "cta",
                obj(vec![
                    (
                        "prior_cumulative_cta_credit",
                        s(money(schedule.prior_cumulative_cta_credit)?),
                    ),
                    (
                        "opening_net_assets_retranslation",
                        s(money(schedule.opening_net_assets_retranslation)?),
                    ),
                    (
                        "period_net_income_spread",
                        s(money(schedule.period_net_income_spread)?),
                    ),
                    (
                        "equity_and_dividend_spread",
                        s(money(schedule.equity_and_dividend_spread)?),
                    ),
                    ("delta_cta_credit", s(money(schedule.delta_cta_credit)?)),
                    (
                        "ending_cumulative_cta_credit",
                        s(money(schedule.ending_cumulative_cta_credit)?),
                    ),
                ]),
            ),
        ]));
    }
    Ok((Json::Arr(rows), human))
}

// ---------------------------------------------------------------------------
// fa recon (anchor | post | book-to-book | intercompany) — plan §12.2–12.3
// ---------------------------------------------------------------------------

const RECON_USAGE: &str = "fa recon <anchor|post|book-to-book|intercompany> ...";
const RECON_INTERCOMPANY_EXAMPLE: &str = "fa recon intercompany [--known-at HEAD|<seq>] [--effective-through YYYY-MM-DD] [--budget <work units>] [--certify | --certificate-out <new-file>] --book <dir> --json";
const RECON_ANCHOR_EXAMPLE: &str = "fa recon anchor (--parent-book <dir> [--parent-certificate <hex|file> | --parent-known-at HEAD|<seq>] | --parent-book-id <32-hex> --parent-known-at <seq>) --book <layer-dir> --json";
const RECON_POST_EXAMPLE: &str = "fa recon post --reason-code <M1-TEMP-DEPRECIATION|M1-PERM-MEALS|...> [--rule-oid <64-hex>] --intent <file|-> [--approval <vid>]... [--dry-run [--plan-out <new-file>]] --book <layer-dir> --json";
const RECON_BRIDGE_EXAMPLE: &str = "fa recon book-to-book (--period <code> | --as-of YYYY-MM-DD) (--parent-book <dir> [--ancestor-book <dir>]... [--parent-certificate <hex|file> | --parent-known-at HEAD|<seq>] | --parent-bundle <hex|file|-> --parent-key <64-hex>... (--parent-receipt <hex|file> | --parent-expect <64-hex>) [--parent-checkpoint <hex|file>]) [--as-known-at HEAD|<seq>|<RFC3339>] --book <layer-dir> --json";
const PORTABLE_PARENT_FLAGS: &[&str] = &[
    "--parent-bundle",
    "--parent-key",
    "--parent-receipt",
    "--parent-expect",
    "--parent-checkpoint",
];

fn unverified_parent_certificate() -> Fail {
    Fail::Refusal(fa_journal::Refusal::new(
        "FA-REF-194",
        fa_journal::refusal::exit::REFUSAL,
        "a parent certificate alone does not authenticate the parent book's snapshot",
        "plan §12.2, FA-INV-13 (authenticated parent snapshots)",
        "pass --parent-book <dir> with --parent-certificate on the host CLI, or supply an authenticated portable parent report bundle via --parent-bundle <hex|file> --parent-key <64-hex> (--parent-receipt <hex|file> | --parent-expect <64-hex>)",
    ))
}

pub(crate) fn recon_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let sub = args.positional.get(1).map(String::as_str);
    if args.flag("--ancestor-book").is_some() && sub != Some("book-to-book") {
        return Err(usage(
            "--ancestor-book is only used by recon book-to-book",
            RECON_BRIDGE_EXAMPLE,
        ));
    }
    if sub != Some("book-to-book") {
        for flag in PORTABLE_PARENT_FLAGS {
            if args.flag(flag).is_some() {
                return Err(usage(
                    format!("{flag} is only used by recon book-to-book"),
                    RECON_BRIDGE_EXAMPLE,
                ));
            }
        }
    }
    match sub {
        Some("anchor") => recon_anchor(ctx, args),
        Some("post") => recon_post(ctx, args),
        Some("book-to-book") => recon_book_to_book(ctx, args),
        Some("intercompany") => recon_intercompany(ctx, args),
        _ => Err(usage(
            "fa recon requires a subcommand: anchor, post, book-to-book, or intercompany",
            RECON_USAGE,
        )),
    }
}

/// The plan's reconciliation spelling uses the same procedure, authority,
/// budget, retained certificate and replay path as an explicit procedure run.
/// Reject every adjustment-layer option instead of silently ignoring it.
fn recon_intercompany(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "fa recon intercompany takes no further positional arguments",
            RECON_INTERCOMPANY_EXAMPLE,
        ));
    }
    let registry = crate::verbs::registry().map_err(|error| Fail::Internal(error.into()))?;
    for flag in args.flags.keys() {
        if !registry.global.flags.contains(flag)
            && ![
                "--grant",
                "--known-at",
                "--as-known-at",
                "--effective-through",
                "--budget",
                "--certificate-out",
            ]
            .contains(&flag.as_str())
        {
            return Err(usage(
                format!("{flag} is not an intercompany reconciliation option"),
                RECON_INTERCOMPANY_EXAMPLE,
            ));
        }
    }
    for switch in &args.switches {
        if !registry.global.switches.contains(switch) && switch != "--certify" {
            return Err(usage(
                format!("{switch} is not an intercompany reconciliation option"),
                RECON_INTERCOMPANY_EXAMPLE,
            ));
        }
    }
    let mut run = args.clone();
    run.positional = vec![
        "procedure".into(),
        "run".into(),
        "recon.intercompany".into(),
    ];
    crate::cli::procedure_cmd(ctx, &run)
}

fn parse_id128_hex(raw: &str, flag: &str) -> Result<fa_model::Id128, Fail> {
    let trimmed = raw.trim();
    if trimmed.len() != 32 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(usage(
            format!("{flag} `{raw}` must be a 32-character hex book id"),
            RECON_ANCHOR_EXAMPLE,
        ));
    }
    let mut out = [0u8; 16];
    for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).unwrap_or("");
        out[idx] = u8::from_str_radix(s, 16).map_err(|_| {
            usage(
                format!("{flag} `{raw}` must be a 32-character hex book id"),
                RECON_ANCHOR_EXAMPLE,
            )
        })?;
    }
    Ok(fa_model::Id128(out))
}

fn parse_parent_known_at(
    raw: &str,
    head: fgdb_types::CommitSeq,
) -> Result<fgdb_types::CommitSeq, Fail> {
    if raw == "HEAD" {
        return Ok(head);
    }
    let seq = raw.parse::<u64>().map_err(|_| {
        usage(
            format!("--parent-known-at `{raw}` must be HEAD or a positive integer sequence"),
            RECON_BRIDGE_EXAMPLE,
        )
    })?;
    if seq == 0 || seq > head.0 {
        return Err(usage(
            format!(
                "--parent-known-at {seq} is outside the parent book's committed range 1..={}",
                head.0
            ),
            RECON_BRIDGE_EXAMPLE,
        ));
    }
    Ok(fgdb_types::CommitSeq(seq))
}

fn read_parent_certificate(
    files: &crate::cli::Files,
    raw: &str,
) -> Result<fa::ReportCertificate, Fail> {
    let trimmed = raw.trim();
    let is_inline_hex = trimmed != "-"
        && trimmed.len() >= 64
        && trimmed.len().is_multiple_of(2)
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
    let bytes = if is_inline_hex {
        decode_unlimited_hex(trimmed, "--parent-certificate")?
    } else {
        let raw_bytes = files.read_bytes(trimmed)?;
        if let Ok(as_str) = std::str::from_utf8(&raw_bytes) {
            let clean = as_str.trim();
            if clean.len() >= 64
                && clean.len().is_multiple_of(2)
                && clean.bytes().all(|b| b.is_ascii_hexdigit())
            {
                decode_unlimited_hex(clean, "--parent-certificate")?
            } else {
                raw_bytes
            }
        } else {
            raw_bytes
        }
    };
    let cert = fa::ReportCertificate::decode(&bytes).map_err(Fail::Refusal)?;
    if cert.output_format() != fa::certificate::OUTPUT_FORMAT {
        return Err(usage(
            format!(
                "--parent-certificate carries output format `{}`, expected `{}`",
                cert.output_format(),
                fa::certificate::OUTPUT_FORMAT
            ),
            "certify a native cumulative stock trial balance in the parent book (`fa tb --period <code> --certify --book <parent-dir>`)",
        ));
    }
    Ok(cert)
}

fn decode_unlimited_hex(hex_text: &str, flag: &str) -> Result<Vec<u8>, Fail> {
    if hex_text.is_empty() || !hex_text.len().is_multiple_of(2) {
        return Err(usage(
            format!("{flag} must be even-length hex"),
            RECON_BRIDGE_EXAMPLE,
        ));
    }
    let mut out = Vec::with_capacity(hex_text.len() / 2);
    for pair in hex_text.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).unwrap_or("");
        let byte = u8::from_str_radix(s, 16).map_err(|_| {
            usage(
                format!("{flag} contains non-hex characters"),
                RECON_BRIDGE_EXAMPLE,
            )
        })?;
        out.push(byte);
    }
    Ok(out)
}

fn read_portable_bytes(
    files: &crate::cli::Files,
    bound_or_daemon: bool,
    raw: &str,
    flag: &str,
) -> Result<Vec<u8>, Fail> {
    let trimmed = raw.trim();
    if bound_or_daemon {
        if trimmed.is_empty()
            || !trimmed.len().is_multiple_of(2)
            || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(usage(
                format!(
                    "{flag} must be inline even-length hex in a daemon or launch-bound request; host filesystem paths are not accepted"
                ),
                RECON_BRIDGE_EXAMPLE,
            ));
        }
        return decode_unlimited_hex(trimmed, flag);
    }
    let is_inline_hex = trimmed != "-"
        && trimmed.len() >= 64
        && trimmed.len().is_multiple_of(2)
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
    if is_inline_hex {
        decode_unlimited_hex(trimmed, flag)
    } else {
        let raw_bytes = files.read_bytes(trimmed)?;
        if let Ok(as_str) = std::str::from_utf8(&raw_bytes) {
            let clean = as_str.trim();
            if clean.len() >= 64
                && clean.len().is_multiple_of(2)
                && clean.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return decode_unlimited_hex(clean, flag);
            }
        }
        Ok(raw_bytes)
    }
}

fn open_parent_book(
    files: &crate::cli::Files,
    bound_or_daemon: bool,
    raw_dir: &str,
    capability: &fa_policy::Capability,
) -> Result<Book, Fail> {
    fa_policy::require(capability, fa_policy::Op::Read, "reading the parent book")
        .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    if bound_or_daemon {
        return Err(usage(
            "--parent-book cannot open an arbitrary host directory in a daemon or launch-bound request",
            "supply an authenticated portable parent report bundle inline via --parent-bundle <hex> --parent-key <64-hex> (--parent-receipt <hex> | --parent-expect <64-hex>), or run on the host CLI with --parent-book <dir>",
        ));
    }
    let dir = files.resolve(raw_dir);
    if !crate::lease::Lease::is_book_dir(&dir) {
        return Err(Fail::Environment(format!(
            "--parent-book `{}` is not a FrankenAccounting book directory",
            dir.display()
        )));
    }
    let keys = fa::BookKeys::load(&dir.join("book.keys"))?;
    let parent = Book::open_dir(&dir, keys, fa::Entropy::production())?;
    admit_whole_book_read(&parent, capability, &[], "reading the parent book")?;
    Ok(parent)
}

/// Resolve the explicit chain at its historical anchors, then compose it from
/// the primary book outwards. Directory order is immediate ancestor first.
/// Every source is admitted under current whole-book Read authority before
/// its anchor is observed, and every native certificate is replayed before a
/// source can leave this function. No source certificate is published here.
fn replay_parent_chain(
    files: &crate::cli::Files,
    bound_or_daemon: bool,
    capability: &fa_policy::Capability,
    layer_id: fa_model::Id128,
    parent: Book,
    certificate: fa::ReportCertificate,
    ancestor_dirs: &[&str],
) -> Result<fa::consolidation::ReplayedParentTrialBalance, Fail> {
    // Decode only the requested civil cutoff here. These bytes grant no
    // authority and are not accepted as output: native replay below validates
    // this certificate and each ancestor before returning the complete source.
    let selected = fa_registers::TrialBalance::decode(&certificate.output).map_err(|error| {
        usage(
            format!("parent trial-balance output cannot be decoded: {error}"),
            RECON_BRIDGE_EXAMPLE,
        )
    })?;
    let through = selected
        .effective_through
        .filter(|_| !selected.activity)
        .ok_or_else(|| {
            usage(
                "the parent certificate must select cumulative stock through a civil date",
                RECON_BRIDGE_EXAMPLE,
            )
        })?;
    let mut seen = std::collections::BTreeSet::from([layer_id]);
    let mut layers: Vec<(Book, fa::ReportCertificate)> = Vec::new();
    let mut directories = ancestor_dirs.iter();
    let mut current = parent;
    let mut current_certificate = certificate;
    loop {
        if !seen.insert(current.context().book_id) {
            return Err(usage(
                "an adjustment-layer parent chain cannot repeat a book",
                "supply each immediate ancestor once, ending at a primary book",
            ));
        }
        match current.book_kind_at(Some(current_certificate.known_at), capability)?? {
            fa::BookKind::Primary => {
                if directories.next().is_some() {
                    return Err(usage(
                        "--ancestor-book includes an unused source after the primary book",
                        "list only the immediate ancestors in order, ending at the primary book",
                    ));
                }
                let mut source =
                    current.replay_parent_trial_balance(capability, &current_certificate)??;
                while let Some((layer, local_certificate)) = layers.pop() {
                    source = layer.replay_layered_parent_trial_balance(
                        capability,
                        &local_certificate,
                        &source,
                    )??;
                }
                return Ok(source);
            }
            fa::BookKind::AdjustmentLayer {
                parent_book_id,
                parent_known_at,
            } => {
                if seen.contains(&parent_book_id) {
                    return Err(usage(
                        "the recorded adjustment-layer anchors contain a cycle",
                        "use an acyclic parent chain whose ancestors end at a primary book",
                    ));
                }
                let Some(directory) = directories.next() else {
                    return Err(usage(
                        format!(
                            "parent book {} is an adjustment layer; its inherited stock requires ancestor {} at sequence {parent_known_at}",
                            current.context().book_id.to_hex(),
                            parent_book_id.to_hex(),
                        ),
                        "append --ancestor-book <dir> for each immediate ancestor, ending at the primary book",
                    ));
                };
                let mut ancestor = open_parent_book(files, bound_or_daemon, directory, capability)?;
                if ancestor.context().book_id != parent_book_id {
                    return Err(usage(
                        format!(
                            "--ancestor-book `{directory}` has book id {}, but the historical anchor requires {}",
                            ancestor.context().book_id.to_hex(),
                            parent_book_id.to_hex(),
                        ),
                        "order --ancestor-book values from the immediate parent's parent through to the primary book",
                    ));
                }
                let at = fgdb_types::CommitSeq(parent_known_at);
                ancestor.prepare_report_history(capability.holder(), capability, Some(at))??;
                let ancestor_certificate = ancestor
                    .certify_trial_balance(
                        capability,
                        fa::TrialBalanceSelection::AsOf(through),
                        Some(at),
                    )??
                    .certificate;
                layers.push((current, current_certificate));
                current = ancestor;
                current_certificate = ancestor_certificate;
            }
        }
    }
}

fn recon_anchor(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "fa recon anchor takes no extra positional arguments",
            RECON_ANCHOR_EXAMPLE,
        ));
    }
    let bound_or_daemon = ctx.authority().is_some() || ctx.routed_through_daemon();
    let capability = ctx.capability(
        args,
        if args.flag("--parent-book").is_some() {
            &["schema_change", "read"]
        } else {
            &["schema_change"]
        },
    )?;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_class(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::SchemaChange,
                book: book.context().book_id,
                legs: &[],
            },
            fa_model::EntryClass::SCHEMA_CONTROL,
        )
        .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))?;
        book.admit_current(&capability)??;
        Ok(())
    })?;

    let has_cert = args.flag("--parent-certificate").is_some();
    let has_book = args.flag("--parent-book").is_some();
    let has_id = args.flag("--parent-book-id").is_some();
    if has_cert && !has_book {
        return Err(unverified_parent_certificate());
    }
    if has_book == has_id {
        return Err(usage(
            "pass exactly one of --parent-book or --parent-book-id; --parent-certificate additionally requires --parent-book",
            RECON_ANCHOR_EXAMPLE,
        ));
    }

    let (parent_book_id, parent_known_at) = if let Some(parent_dir) = args.flag("--parent-book") {
        let mut parent = open_parent_book(&ctx.files, bound_or_daemon, parent_dir, &capability)?;
        if let Some(cert_raw) = args.flag("--parent-certificate") {
            if args.flag("--parent-known-at").is_some() {
                return Err(usage(
                    "--parent-certificate already binds parent_known_at; omit --parent-known-at",
                    RECON_ANCHOR_EXAMPLE,
                ));
            }
            let certificate = read_parent_certificate(&ctx.files, cert_raw)?;
            parent.prepare_report_history(
                capability.holder(),
                &capability,
                Some(certificate.known_at),
            )??;
            let source = parent.replay_parent_trial_balance(&capability, &certificate)??;
            (source.book_id(), source.known_at())
        } else {
            let head = parent.head(&capability)??;
            let seq = match args.flag("--parent-known-at") {
                Some(raw) => parse_parent_known_at(raw, head)?,
                None => head,
            };
            (parent.context().book_id, seq)
        }
    } else {
        let id_raw = args.require("--parent-book-id", "<32-hex>")?;
        let seq_raw = args.require("--parent-known-at", "<seq>")?;
        let id = parse_id128_hex(id_raw, "--parent-book-id")?;
        let seq = seq_raw.parse::<u64>().map_err(|_| {
            usage(
                format!("--parent-known-at `{seq_raw}` must be a positive integer sequence"),
                RECON_ANCHOR_EXAMPLE,
            )
        })?;
        (id, fgdb_types::CommitSeq(seq))
    };

    let anchored = book.anchor_adjustment_layer(&capability, parent_book_id, parent_known_at)??;
    ctx.out.at_book(&book)?;
    let human = format!(
        "anchored book {} as AdjustmentLayer of parent {} at parent_known_at {} (recorded at {}, document {})",
        book.context().book_id.to_hex(),
        anchored.parent_book_id.to_hex(),
        anchored.parent_known_at.0,
        anchored.recorded_at.0,
        hex(&anchored.document_oid.0),
    );
    ctx.out.event(
        "adjustment_layer_anchored",
        vec![
            ("layered_book_id", s(book.context().book_id.to_hex())),
            ("parent_book_id", s(anchored.parent_book_id.to_hex())),
            (
                "parent_known_at",
                Json::Int(i128::from(anchored.parent_known_at.0)),
            ),
            ("document_oid", s(hex(&anchored.document_oid.0))),
            ("doc_commit", s(hex(&anchored.doc_commit))),
            ("recorded_at", Json::Int(i128::from(anchored.recorded_at.0))),
            ("already_recorded", Json::Bool(anchored.already_recorded)),
        ],
        &human,
    );
    Ok(())
}

fn recon_post(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "fa recon post takes no extra positional arguments",
            RECON_POST_EXAMPLE,
        ));
    }
    crate::cli::check_post_planning_options(args)?;
    let reason_raw = args.require("--reason-code", "<M1-...>")?;
    let Some(reason_code) = fa::BookToBookReasonCode::parse(reason_raw) else {
        let valid: Vec<&str> = fa::BookToBookReasonCode::ALL
            .iter()
            .map(|c| c.as_str())
            .collect();
        return Err(usage(
            format!(
                "unknown --reason-code `{reason_raw}`; valid codes: {}",
                valid.join(", ")
            ),
            RECON_POST_EXAMPLE,
        ));
    };
    let rule_version_oid = match args.flag("--rule-oid") {
        Some(raw) => fa_model::Oid(crate::document::hex32(raw, "--rule-oid")?),
        None => fa_model::Oid(fa_model::domain_digest(
            b"fa:book-to-book:manual-rule:v1",
            &[reason_code.as_str().as_bytes()],
        )),
    };
    let intent_path = args.require("--intent", "<file|->")?;
    let pre_cap = ctx.capability(args, &["post"])?;
    if pre_cap.profile() == fa_policy::Profile::Agent {
        return Err(Fail::Refusal(fa_journal::policy::refusal(
            &fa_policy::Denial::AgentOnTrunk,
        )));
    }
    fa_policy::require(
        &pre_cap,
        fa_policy::Op::Post,
        "posting an adjustment-layer entry",
    )
    .and_then(|()| fa_policy::admit_direct_write(&pre_cap))
    .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))?;
    ctx.books.admit_current_before_input(args, &pre_cap)?;
    let text = ctx.files.read_text(intent_path)?;
    let doc = crate::json::parse(&text)
        .map_err(|e| usage(format!("{intent_path}: {e}"), RECON_POST_EXAMPLE))?;
    let who = ctx.principal(args);
    let capability = ctx.capability(args, crate::fx::posting_ops(&doc))?;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_base(
            &capability,
            &fa_policy::Intent {
                principal: who,
                trunk: true,
                op: fa_policy::Op::Post,
                book: book.context().book_id,
                legs: &[],
            },
        )
        .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))?;
        crate::fx::admit_intent_sources(book, &capability, &doc)
    })?;

    let (mut req, class_name) =
        crate::cli::build_recon_post_request(&ctx.out, &mut book, args, &doc, who, capability)?;
    book.attach_book_to_book_tag(&mut req.proposal, reason_code, rule_version_oid)?;

    // Rebind any explicit `--approval <vid>` references to the tagged proposal_digest.
    if !args.flag_all("--approval").is_empty() {
        let digest = req
            .proposal
            .proposal_digest()
            .map_err(|e| Fail::Internal(format!("recon post proposal_digest: {e}")))?;
        let mut approvals = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for raw_app in args.flag_all("--approval") {
            let approval_vid = crate::cli::parse_vid(raw_app, "--approval")?;
            if !seen.insert(approval_vid) {
                return Err(usage("duplicate --approval supplied", RECON_POST_EXAMPLE));
            }
            approvals.push(fa_model::ApprovalRef {
                approval_vid,
                approved_digest: digest,
            });
        }
        req.approvals = approvals;
    }

    if args.switch("--dry-run") {
        let intent = fa::PostIntent::new(req.proposal, req.approvals).map_err(|e| {
            usage(
                format!("cannot plan adjustment entry: {e}"),
                RECON_POST_EXAMPLE,
            )
        })?;
        let plan = book.plan(intent, &req.capability)??;
        return crate::cli::emit_post_plan(
            &ctx.out,
            &book,
            &ctx.files,
            args,
            &plan,
            &req.capability,
        );
    }
    let posted = book.post(req)??;
    ctx.out.at_book(&book)?;
    crate::cli::emit_posted(&ctx.out, posted, &class_name, false, None, None)
}

fn recon_book_to_book(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "fa recon book-to-book takes no extra positional arguments",
            RECON_BRIDGE_EXAMPLE,
        ));
    }
    let period = args.flag("--period").map(str::to_string);
    let as_of = match args.flag("--as-of") {
        Some(raw) => Some(
            fa_time::DateDay::parse(raw)
                .map_err(|e| usage(format!("--as-of `{raw}`: {e:?}"), RECON_BRIDGE_EXAMPLE))?,
        ),
        None => None,
    };
    if period.is_some() == as_of.is_some() {
        return Err(usage(
            "pass exactly one of --period <code> or --as-of YYYY-MM-DD",
            RECON_BRIDGE_EXAMPLE,
        ));
    }
    enum ParentSourceMode<'a> {
        NativeDir(&'a str),
        PortableBundle(&'a str),
    }

    let bound_or_daemon = ctx.authority().is_some() || ctx.routed_through_daemon();
    let capability = ctx.capability(args, &["read", "reconcile"])?;
    let mut parent_mode = None;
    let mut known_at = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        admit_whole_book_read(
            book,
            &capability,
            &[fa_policy::Op::Reconcile],
            "reconciling a book-to-book bridge",
        )?;
        let dir = args.flag("--parent-book");
        let bundle = args.flag("--parent-bundle");
        if dir.is_some() && bundle.is_some() {
            return Err(usage(
                "pass either --parent-book <dir> or --parent-bundle <hex|file>, not both",
                RECON_BRIDGE_EXAMPLE,
            ));
        }
        let has_portable_aux = args.flag("--parent-key").is_some()
            || args.flag("--parent-receipt").is_some()
            || args.flag("--parent-expect").is_some()
            || args.flag("--parent-checkpoint").is_some();
        if let Some(dir) = dir {
            if has_portable_aux {
                return Err(usage(
                    "--parent-key, --parent-receipt, --parent-expect, and --parent-checkpoint require --parent-bundle and cannot be combined with --parent-book",
                    RECON_BRIDGE_EXAMPLE,
                ));
            }
            parent_mode = Some(ParentSourceMode::NativeDir(dir));
        } else if let Some(bundle) = bundle {
            if args.flag_all("--parent-bundle").len() > 1 {
                return Err(usage(
                    "--parent-bundle may be supplied only once",
                    RECON_BRIDGE_EXAMPLE,
                ));
            }
            for single in ["--parent-receipt", "--parent-expect", "--parent-checkpoint"] {
                if args.flag_all(single).len() > 1 {
                    return Err(usage(
                        format!("{single} may be supplied only once"),
                        RECON_BRIDGE_EXAMPLE,
                    ));
                }
            }
            for conflict in ["--ancestor-book", "--parent-certificate", "--parent-known-at"] {
                if args.flag(conflict).is_some() {
                    return Err(usage(
                        format!("{conflict} cannot be combined with --parent-bundle"),
                        RECON_BRIDGE_EXAMPLE,
                    ));
                }
            }
            parent_mode = Some(ParentSourceMode::PortableBundle(bundle));
        } else {
            return Err(if has_portable_aux {
                usage(
                    "--parent-bundle <hex|file> is required with --parent-key / --parent-receipt / --parent-expect / --parent-checkpoint",
                    RECON_BRIDGE_EXAMPLE,
                )
            } else if args.flag("--parent-certificate").is_some() {
                unverified_parent_certificate()
            } else {
                usage(
                    "pass either --parent-book <dir> or --parent-bundle <hex|file> --parent-key <64-hex> (--parent-receipt <hex|file> | --parent-expect <64-hex>)",
                    RECON_BRIDGE_EXAMPLE,
                )
            });
        }
        let at = known_at_read_flag(args, book, out, &capability)?.0;
        crate::cli::reject_future_whole_book_prefix(book, &capability, at)?;
        known_at = Some(at);
        Ok(())
    })?;
    let parent_mode = parent_mode
        .ok_or_else(|| Fail::Internal("parent source mode missing after admission".into()))?;
    let known_at = known_at.flatten();
    if let Some(seq) = known_at {
        ctx.out.at_prefix(&book, seq);
    }
    book.prepare_report_history(capability.holder(), &capability, known_at)??;
    let source = match parent_mode {
        ParentSourceMode::PortableBundle(raw_bundle) => {
            let raw_keys = args.flag_all("--parent-key");
            if raw_keys.is_empty() {
                return Err(usage(
                    "--parent-bundle requires at least one independently trusted --parent-key <64-hex>",
                    RECON_BRIDGE_EXAMPLE,
                ));
            }
            let mut trusted_keys = Vec::with_capacity(raw_keys.len());
            for raw_key in raw_keys {
                trusted_keys.push(crate::proof::fixed_hex::<32>(
                    raw_key.trim(),
                    "--parent-key",
                )?);
            }
            let via_stdin = raw_bundle.trim() == "-";
            let missing_stdin = || {
                usage(
                    "--parent-bundle - requires the caller to forward the binary parent report bundle on stdin",
                    "pipe the parent bundle into fa recon book-to-book --parent-bundle -, or pass its complete hex inline",
                )
            };
            let bundle_bytes = if bound_or_daemon && via_stdin {
                let crate::cli::Stdin::Forwarded(bytes) = &ctx.files.stdin else {
                    return Err(missing_stdin());
                };
                Cow::Borrowed(bytes.as_slice())
            } else {
                Cow::Owned(read_portable_bytes(
                    &ctx.files,
                    bound_or_daemon,
                    raw_bundle,
                    "--parent-bundle",
                )?)
            };
            if via_stdin && bundle_bytes.is_empty() {
                return Err(missing_stdin());
            }
            let receipt_bytes = args
                .flag("--parent-receipt")
                .map(|raw| {
                    read_portable_bytes(&ctx.files, bound_or_daemon, raw, "--parent-receipt")
                })
                .transpose()?;
            let checkpoint_bytes = args
                .flag("--parent-checkpoint")
                .map(|raw| {
                    read_portable_bytes(&ctx.files, bound_or_daemon, raw, "--parent-checkpoint")
                })
                .transpose()?;
            let expected_cert = args
                .flag("--parent-expect")
                .map(|raw| crate::proof::fixed_hex::<32>(raw.trim(), "--parent-expect"))
                .transpose()?;
            fa::ReplayedParentTrialBalance::verify_portable_parent(&fa::PortableParentBundle {
                bundle: &bundle_bytes,
                trusted_keys: &trusted_keys,
                expected_checkpoint: checkpoint_bytes.as_deref(),
                receipt: receipt_bytes.as_deref(),
                expected_certificate: expected_cert.as_ref(),
            })
            .map_err(Fail::Refusal)?
        }
        ParentSourceMode::NativeDir(parent_dir) => {
            let through = if let Some(code) = period.as_deref() {
                let scope = book.read_scope(capability.holder(), &capability)??;
                let Some(row) = scope.period_at(code, known_at)?? else {
                    let at = match known_at {
                        Some(at) => at,
                        None => scope.head()??,
                    };
                    return Err(fa_journal::Refusal::unknown_period(code, at).into());
                };
                fa_time::DateDay(row.end.0.checked_sub(1).ok_or_else(|| {
                    Fail::Internal("adjustment-layer period end underflow".into())
                })?)
            } else {
                as_of.expect("checked mutual exclusion")
            };
            let mut parent =
                open_parent_book(&ctx.files, bound_or_daemon, parent_dir, &capability)?;
            let certificate = if let Some(cert_raw) = args.flag("--parent-certificate") {
                if args.flag("--parent-known-at").is_some() {
                    return Err(usage(
                        "--parent-certificate already binds parent_known_at; omit --parent-known-at",
                        RECON_BRIDGE_EXAMPLE,
                    ));
                }
                let certificate = read_parent_certificate(&ctx.files, cert_raw)?;
                parent.prepare_report_history(
                    capability.holder(),
                    &capability,
                    Some(certificate.known_at),
                )??;
                certificate
            } else {
                let head = parent.head(&capability)??;
                let parent_seq = match args.flag("--parent-known-at") {
                    Some(raw) => parse_parent_known_at(raw, head)?,
                    None => head,
                };
                parent.prepare_report_history(
                    capability.holder(),
                    &capability,
                    Some(parent_seq),
                )??;
                // A layer owns its calendar. Parent period names and boundaries can
                // differ, so carry the selected layer's historical civil cutoff through
                // the whole source chain instead of matching current period codes.
                let selection = fa::TrialBalanceSelection::AsOf(through);
                // This read-only certificate is an internal replay input. It is
                // neither published nor exported under the caller's Read authority.
                parent
                    .certify_trial_balance(&capability, selection, Some(parent_seq))??
                    .certificate
            };
            replay_parent_chain(
                &ctx.files,
                bound_or_daemon,
                &capability,
                book.context().book_id,
                parent,
                certificate,
                &args.flag_all("--ancestor-book"),
            )?
        }
    };
    let recon = book.reconcile_book_to_book_from_parent(
        &capability,
        &source,
        period.as_deref(),
        as_of,
        known_at,
    )??;

    let bridge = &recon.bridge;
    ctx.out
        .at_prefix(&book, fgdb_types::CommitSeq(bridge.layered_known_at));
    let units =
        crate::cli::units_at_known_at(&book, fgdb_types::CommitSeq(bridge.layered_known_at));
    let units = units.as_ref();
    let money =
        |unit: u32, mantissa: i128| render_amount(Amount::new(UnitId(unit), mantissa), units);
    let bridge_bytes = bridge
        .canonical_bytes()
        .map_err(|e| Fail::Internal(format!("encode book-to-book bridge: {e}")))?;

    let mut human = vec![format!(
        "book-to-book bridge: parent {} @ {} -> layer {} @ {} through {} (digest {})",
        bridge.parent_book_id.to_hex(),
        bridge.parent_known_at,
        bridge.layered_book_id.to_hex(),
        bridge.layered_known_at,
        recon.effective_through.render(),
        hex(&recon.bridge_digest.0),
    )];

    let mut rows_json = Vec::with_capacity(bridge.rows.len());
    for row in &bridge.rows {
        let p_str = money(row.unit_id, row.parent_net)?;
        let a_str = money(row.unit_id, row.adjustments_net)?;
        let l_str = money(row.unit_id, row.layered_net)?;
        let unit_code = recon
            .unit_codes
            .get(&row.unit_id)
            .cloned()
            .or_else(|| registered_unit_code(UnitId(row.unit_id), units).ok())
            .unwrap_or_else(|| row.unit_id.to_string());
        human.push(format!(
            "  {:<12} ({})  parent {:>16}  + adj {:>16}  = layer {:>16}",
            row.account_code, unit_code, p_str, a_str, l_str
        ));
        let mut exps_json = Vec::with_capacity(row.explanations.len());
        for exp in &row.explanations {
            let d_str = money(row.unit_id, exp.net_delta)?;
            human.push(format!(
                "      [{}] entry {:032x}  delta {:>16}  (permanent={})",
                exp.reason_code.as_str(),
                exp.entry_id,
                d_str,
                exp.reason_code.is_permanent(),
            ));
            exps_json.push(obj(vec![
                ("entry", s(format!("{:032x}", exp.entry_id))),
                ("rule_version_oid", s(hex(&exp.rule_version_oid.0))),
                ("reason_code", s(exp.reason_code.as_str())),
                ("permanent", Json::Bool(exp.reason_code.is_permanent())),
                ("net_delta", s(d_str)),
            ]));
        }
        rows_json.push(obj(vec![
            ("account", s(format!("{:032x}", row.account_id))),
            ("code", s(&row.account_code)),
            ("unit", s(unit_code)),
            ("parent_net", s(p_str)),
            ("adjustments_net", s(a_str)),
            ("layered_net", s(l_str)),
            ("explanations", Json::Arr(exps_json)),
        ]));
    }

    ctx.out.event(
        "book_to_book_reconciled",
        vec![
            ("parent_book_id", s(bridge.parent_book_id.to_hex())),
            (
                "parent_known_at",
                Json::Int(i128::from(bridge.parent_known_at)),
            ),
            ("layered_book_id", s(bridge.layered_book_id.to_hex())),
            (
                "layered_known_at",
                Json::Int(i128::from(bridge.layered_known_at)),
            ),
            ("period", recon.period.as_deref().map_or(Json::Null, s)),
            ("effective_through", s(recon.effective_through.render())),
            ("bridge_digest", s(hex(&recon.bridge_digest.0))),
            ("parent_source_digest", s(hex(&source.source_digest()))),
            (
                "parent_ancestry",
                Json::Arr(
                    source
                        .ancestry()
                        .iter()
                        .map(|(id, at)| {
                            obj(vec![
                                ("book_id", s(id.to_hex())),
                                ("known_at", Json::Int(i128::from(at.0))),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("bytes", s(hex(&bridge_bytes))),
            ("rows", Json::Arr(rows_json)),
        ],
        &human.join("\n"),
    );
    Ok(())
}
