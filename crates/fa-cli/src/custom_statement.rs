//! Review, activate and report a company's own financial statement layout.

use fa::{
    Book, CustomStatementDefinition, CustomStatementReport, CustomStatementSelection,
    CustomStatementTraceRequest,
};
use fa_model::ApprovalRef;
use fa_policy::Capability;
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::cli::{BookRef, Ctx, Fail, hex, known_at_read_flag, parse_vid, usage};
use crate::json::{Json, obj, s};

const DEFINE: &str = "fa statement define --file layout.toml --from 2026-01-01 --key layout-v1 --plan-out layout.plan";
const ACTIVATE: &str = "fa statement activate --plan layout.plan --approval <vid> --approval <vid>";
const REPORT: &str = "fa statement custom --definition <name> --for FY2026-P03 [--compare FY2025-P03] [--functional] [--certify | --branch draft:<name>|scenario:<name>]";
const TRACE: &str = "fa statement trace --definition <company-layout> --for FY2026-P03 --before <seq> [--after HEAD|<seq>] [--functional] [--certify]";

pub(crate) fn command(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional[1].as_str() {
        "template" => template(ctx, args),
        "define" => define(ctx, args),
        "activate" => activate(ctx, args),
        "lint" => lint(ctx, args),
        "custom" => report(ctx, args),
        _ => Err(usage("unknown custom statement operation", REPORT)),
    }
}

fn options(args: &Args, allowed: &[&str], switches: &[&str], example: &str) -> Result<(), Fail> {
    let registry = crate::verbs::registry().map_err(|error| Fail::Internal(error.into()))?;
    let verb = registry
        .verbs
        .iter()
        .find(|verb| verb.name == "statement")
        .ok_or_else(|| Fail::Internal("statement verb is missing".into()))?;
    for flag in &verb.flags {
        let values = args.flag_all(flag);
        if !values.is_empty() && !allowed.contains(&flag.as_str()) {
            return Err(usage(
                format!("{flag} does not apply to statement {}", args.positional[1]),
                example,
            ));
        }
        if values.len() > 1 && flag != "--approval" {
            return Err(usage(format!("{flag} must occur only once"), example));
        }
    }
    for switch in &verb.switches {
        if args.switch(switch) && !switches.contains(&switch.as_str()) {
            return Err(usage(
                format!(
                    "{switch} does not apply to statement {}",
                    args.positional[1]
                ),
                example,
            ));
        }
    }
    Ok(())
}

fn file_definition(
    files: &crate::cli::Files,
    args: &Args,
) -> Result<CustomStatementDefinition, Fail> {
    let path = args.require(
        "--file",
        "a custom statement TOML file, or - for inline source",
    )?;
    let source = files.read_text(path)?;
    CustomStatementDefinition::from_toml(&source).map_err(|error| {
        usage(
            format!("statement definition: {error}"),
            "fa statement template --definition balance-sheet --out layout.toml",
        )
    })
}

fn template(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str =
        "fa statement template --definition us_gaap_small_company_balance_sheet --out layout.toml";
    options(args, &["--definition", "--out"], &[], EXAMPLE)?;
    let name = args.require("--definition", "the definition to start from")?;
    let definition = fa::statements::definition_template(name).ok_or_else(|| {
        usage(
            format!(
                "no statement definition is named `{name}`; a layout can start from {}",
                fa::statements::LINTABLE_DEFINITIONS.join(", ")
            ),
            EXAMPLE,
        )
    })?;
    let source = definition
        .to_toml()
        .map_err(|error| usage(error.to_string(), EXAMPLE))?;
    if let Some(path) = args.flag("--out") {
        crate::cli::write_new_output_file(
            &ctx.files,
            path,
            source.as_bytes(),
            "statement template",
            "--out",
        )?;
    }
    ctx.out.event(
        "statement_definition_template",
        vec![
            ("definition", s(&definition.name)),
            ("source", s(&source)),
            ("path", args.flag("--out").map_or(Json::Null, s)),
        ],
        &source,
    );
    Ok(())
}

fn lint(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str = "fa statement lint --file layout.toml [--as-known-at <seq>] --json";
    options(
        args,
        &["--file", "--as-known-at", "--known-at"],
        &[],
        EXAMPLE,
    )?;
    let _path = args.require(
        "--file",
        "a custom statement TOML file, or - for inline source",
    )?;
    let cap = ctx.capability(args, &["read"])?;
    let who = ctx.principal(args);
    let mut admitted = None;
    let out = &ctx.out;
    let files = &ctx.files;
    let book = ctx.books.open_admitted_unstamped(args, |book| {
        let scope = book.read_scope(who, &cap)??;
        let (known_at, _) = known_at_read_flag(args, book, out, &cap)?;
        let at = scope.admit_whole_book(known_at)??;
        crate::cli::reject_future_whole_book_prefix(book, &cap, known_at)?;
        crate::cli::prepare_native_certificate_history(book, &cap, known_at)?;
        let definition = file_definition(files, args)?;
        admitted = Some((at, definition));
        Ok(())
    })?;
    let (at, definition) = admitted
        .ok_or_else(|| Fail::Internal("statement lint known-at coordinate is missing".into()))?;
    ctx.out.at_prefix(&book, at);
    let lint = book.lint_statement_definition(&cap, &definition, at)??;
    crate::cli::render_statement_lint(ctx, &lint, at)
}

fn define(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(
        args,
        &["--file", "--from", "--key", "--plan-out"],
        &["--dry-run"],
        DEFINE,
    )?;
    let _path = args.require(
        "--file",
        "a custom statement TOML file, or - for inline source",
    )?;
    let from = args.require("--from", "the civil date the layout takes effect")?;
    let from = DateDay::parse(from).map_err(|e| usage(format!("--from: {e:?}"), DEFINE))?;
    let key = args.require("--key", "a stable activation intent key")?;
    let cap = ctx.capability(args, &["rule_change"])?;
    let who = ctx.principal(args);
    let book = ctx.books.open_admitted(args, |book| {
        // Match `fa::statement_definition::admit_definition`: nonpublishing
        // plan preparation allows `requires_dry_run` while refusing Agents on
        // trunk, missing `rule_change`, wrong-book, scoped, expired, or
        // revoked capabilities before reading the caller's `--file`.
        fa_policy::admit_preparation(
            &cap,
            &fa_policy::Intent {
                principal: who,
                trunk: true,
                op: fa_policy::Op::RuleChange,
                book: book.context().book_id,
                legs: &[],
            },
            &fa_policy::Reach::whole_book(true),
            None,
            None,
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&cap)??;
        Ok(())
    })?;
    let definition = file_definition(&ctx.files, args)?;
    let plan = book.plan_statement_definition(&cap, definition, from, key.as_bytes())??;
    let digest = plan
        .proposal_digest()
        .map_err(|e| Fail::Internal(format!("statement activation digest: {e}")))?;
    let bytes = plan
        .encode()
        .map_err(|e| Fail::Internal(format!("statement review encoding: {e}")))?;
    if let Some(path) = args.flag("--plan-out") {
        crate::cli::write_new_output_file(
            &ctx.files,
            path,
            &bytes,
            "statement activation review",
            "--plan-out",
        )?;
    }
    ctx.out.at_book(&book)?;
    ctx.out.event("statement_definition_plan", vec![
        ("definition", s(&plan.definition.name)),
        ("version", Json::Int(plan.definition.version.into())),
        ("definition_digest", s(hex(&plan.definition.digest().map_err(|e| Fail::Internal(e.to_string()))?.0))),
        ("effective_from", s(plan.effective_from.render())),
        ("chart_digest", s(hex(&plan.chart_digest))),
        ("principal", s(format!("{:032x}", plan.principal_ref.0))),
        ("proposal_digest", s(hex(&digest))),
        ("bytes", s(hex(&bytes))),
    ], &format!("Reviewed {} v{} from {}. Two independent Human approvers approve {} with fa approve --proposal <digest> --sign-key <key file>; then {ACTIVATE}.\nCanonical review bytes:\n{}",
        plan.definition.name, plan.definition.version, plan.effective_from.render(), hex(&digest), hex(&bytes)));
    Ok(())
}

fn activate(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(args, &["--plan", "--file", "--approval"], &[], ACTIVATE)?;
    let path = match (args.flag("--plan"), args.flag("--file")) {
        (Some(path), None) | (None, Some(path)) => path,
        _ => {
            return Err(usage(
                "activation takes exactly one --plan (or inline --file -)",
                ACTIVATE,
            ));
        }
    };
    let cap = ctx.capability(args, &["rule_change"])?;
    let who = ctx.principal(args);
    let mut parsed_activation = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_rule_change(who, &cap)??;
        let bytes = crate::cli::read_plan_bytes(
            &ctx.files,
            path,
            fa::statement_definition::STATEMENT_DEFINITION_PLAN_FORMAT,
            "statement activation",
        )?;
        let plan = fa::statement_definition::StatementDefinitionPlan::decode(&bytes)
            .map_err(|e| usage(format!("invalid statement activation review: {e}"), DEFINE))?;
        let digest = plan
            .proposal_digest()
            .map_err(|e| Fail::Internal(format!("statement activation digest: {e}")))?;
        let approvals = args
            .flag_all("--approval")
            .iter()
            .map(|vid| {
                Ok(ApprovalRef {
                    approval_vid: parse_vid(vid, "--approval")?,
                    approved_digest: digest,
                })
            })
            .collect::<Result<Vec<_>, Fail>>()?;
        parsed_activation = Some((plan, approvals));
        Ok(())
    })?;
    let (plan, approvals) = parsed_activation.ok_or_else(|| {
        Fail::Internal("statement activation plan missing after admission".into())
    })?;
    let activated = book.activate_statement_definition(&cap, plan, approvals)??;
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "statement_definition_activated",
        vec![
            ("definition", s(&activated.definition.name)),
            ("version", Json::Int(activated.definition.version.into())),
            ("definition_digest", s(hex(&activated.definition_oid.0))),
            ("activation", s(format!("{:032x}", activated.activation.0))),
            ("effective_from", s(activated.effective_from.render())),
            ("recorded_at", Json::Int(activated.recorded_at.0.into())),
            ("already_recorded", Json::Bool(activated.already_recorded)),
        ],
        &format!(
            "{} {} v{} from {} at sequence {}",
            if activated.already_recorded {
                "Already activated"
            } else {
                "Activated"
            },
            activated.definition.name,
            activated.definition.version,
            activated.effective_from.render(),
            activated.recorded_at.0
        ),
    );
    Ok(())
}

/// Resolve a company's layout once at the requested historical frontier.
/// Report, trace and comparative columns share this exact selection; later
/// activations cannot silently change the question midway through a trace.
fn active_selection(
    book: &BookRef<'_>,
    who: VId,
    capability: &Capability,
    args: &Args,
    at: CommitSeq,
    presentation: Option<fa::PresentationRoundingSpec>,
) -> Result<CustomStatementSelection, Fail> {
    let name = args.require("--definition", "the activated company layout's name")?;
    let period = args.require("--for", "the current fiscal period")?;
    let row = book
        .read_scope(who, capability)??
        .period_at(period, Some(at))??
        .ok_or_else(|| fa_journal::Refusal::unknown_period(period, at))?;
    let day = DateDay(
        row.end
            .0
            .checked_sub(1)
            .ok_or_else(|| Fail::Internal("period end underflow".into()))?,
    );
    let active = book
        .active_statement_definition(capability, name, day, at)??
        .ok_or_else(|| {
            usage(
                format!(
                    "no approved definition {name} is in force for {day} at {}",
                    at.0
                ),
                DEFINE,
            )
        })?;
    Ok(CustomStatementSelection {
        definition: active.definition,
        activation: active.activation,
        activated_at: active.recorded_at,
        functional: args.switch("--functional"),
        periods: vec![period.into()],
        comparative: args
            .flag("--compare")
            .into_iter()
            .map(str::to_string)
            .collect(),
        presentation,
    })
}

/// A direct company trace pins the approved layout at BEFORE. Saved traces
/// enter through the existing --from-diff route and retain that comparison's
/// complete question and original endpoint certificates instead.
pub(crate) fn trace(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(
        args,
        &[
            "--definition",
            "--for",
            "--compare",
            "--before",
            "--after",
            "--max-publications",
            "--certificate-out",
            "--scale-digits",
            "--rounding",
            "--residual-line",
            "--residual-label",
        ],
        &["--certify", "--functional"],
        TRACE,
    )?;
    let before = CommitSeq(
        args.require("--before", "the first recorded sequence")?
            .parse()
            .map_err(|_| usage("--before must be a recorded CommitSeq integer", TRACE))?,
    );
    let after = match args.flag("--after") {
        None | Some("HEAD") => None,
        Some(raw) => Some(CommitSeq(raw.parse().map_err(|_| {
            usage(
                "--after must be HEAD or a recorded CommitSeq integer",
                TRACE,
            )
        })?)),
    };
    let presentation = rounding(args)?;
    let max_publications = crate::cli::max_publications(args)?;
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let capability = ctx.capability(
        args,
        if certify {
            &["read", "produce"]
        } else {
            &["read"]
        },
    )?;
    let who = ctx.principal(args);
    let mut book = ctx.books.open_admitted(args, |book| {
        crate::cli::prepare_certificate_history(
            book,
            &capability,
            if certify {
                &[fa_policy::Op::Produce]
            } else {
                &[]
            },
            Some(before),
        )
    })?;
    let selection = active_selection(&book, who, &capability, args, before, presentation)?;
    let functional = selection.functional;
    let request = CustomStatementTraceRequest {
        selection,
        before,
        after,
        max_publications,
    };
    ctx.out.at_book(&book)?;
    if certify {
        let certified = if functional {
            book.certify_functional_custom_statement_trace(who, &capability, &request)??
        } else {
            book.certify_custom_statement_trace(who, &capability, &request)??
        };
        return crate::cli::emit_certified_statement_trace(
            &ctx.out,
            &ctx.files,
            args,
            &mut book,
            &capability,
            &certified,
        );
    }
    let trace = if functional {
        book.functional_custom_statement_trace(who, &capability, &request)??
    } else {
        book.custom_statement_trace(who, &capability, &request)??
    };
    crate::cli::render_statement_trace(&ctx.out, &book, &trace, None)
}

fn report(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(
        args,
        &[
            "--definition",
            "--for",
            "--compare",
            "--known-at",
            "--as-known-at",
            "--as-issued-to",
            "--as-reported-in",
            "--branch",
            "--certificate-out",
            "--scale-digits",
            "--rounding",
            "--residual-line",
            "--residual-label",
        ],
        &[
            "--certify",
            "--functional",
            "--as-originally-reported",
            "--as-currently-stated",
        ],
        REPORT,
    )?;
    let name = args.require("--definition", "the activated company layout's name")?;
    let period = args.require("--for", "the current fiscal period")?;
    let view = crate::issuance::reported_view(args, REPORT)?;
    let rounding_spec = rounding(args)?;
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let cap = ctx.capability(
        args,
        if certify {
            &["read", "produce"]
        } else {
            &["read"]
        },
    )?;
    let who = ctx.principal(args);
    let mut parsed_known_at = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        if certify {
            fa_policy::admit_direct_write(&cap)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            crate::cli::admit_whole_book_read(
                book,
                &cap,
                &[fa_policy::Op::Produce],
                "certifying a company statement",
            )?;
        } else if view.is_some() {
            crate::cli::admit_whole_book_read(
                book,
                &cap,
                &[],
                "reading a reported company statement",
            )?;
        }
        let _ = book.read_scope(who, &cap)??;
        let (known_at, instant) = known_at_read_flag(args, book, out, &cap)?;
        if instant.is_some() {
            return Err(usage(
                "custom statement reports currently select an explicit recorded sequence or HEAD",
                "--as-known-at HEAD|<seq>",
            ));
        }
        fa_policy::reach(
            &cap,
            &fa_policy::Reach {
                observes: known_at.map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
                ..fa_policy::Reach::whole_book(true)
            },
            None,
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.read_scope(who, &cap)??.admit_whole_book(known_at)??;
        crate::cli::reject_future_whole_book_prefix(book, &cap, known_at)?;
        crate::cli::prepare_native_certificate_history(book, &cap, known_at)?;
        parsed_known_at = known_at;
        Ok(())
    })?;
    let mut known_at = parsed_known_at;
    if let Some(seq) = known_at {
        ctx.out.at_prefix(&book, seq);
    }
    // Issuance views select the complete saved question, not just its
    // frontier. A later layout can already have been active at that same
    // frontier when an older layout's certificate left the entity.
    let source = match view {
        Some(crate::issuance::ReportedView::Originally) => {
            let original = book.originally_reported(&cap, period)??;
            known_at = Some(original.known_at);
            match original.basis {
                fa_journal::ReportedBasis::Issuance(record) => {
                    Some(book.reported_statement(&cap, &record.issuance.certificate, period)??)
                }
                fa_journal::ReportedBasis::Lock(_) => None,
            }
        }
        Some(crate::issuance::ReportedView::IssuedTo(audience)) => {
            let issued = book.issued_to(&cap, period, audience)??;
            Some(book.reported_statement(&cap, &issued.issuance.certificate, period)??)
        }
        Some(crate::issuance::ReportedView::ReportedIn(certificate)) => {
            Some(book.reported_statement(&cap, &certificate, period)??)
        }
        None => None,
    };
    if let Some(source) = &source {
        known_at = Some(source.known_at);
    }
    if view.is_some() || matches!(book, BookRef::Replay { .. }) {
        book.prepare_native_certificate_history(&cap, known_at)?;
    }
    let at = match known_at {
        Some(seq) => seq,
        None => book.head(&cap)??,
    };
    ctx.out.at_prefix(&book, at);
    book.read_scope(who, &cap)??.admit_whole_book(Some(at))??;
    let selection = if let Some(source) = &source {
        let fa::ReportSelection::CustomStatement(selection) = &source.selection else {
            return Err(saved_question_mismatch(
                "the reported certificate is not a company statement",
            ));
        };
        if selection.definition.name != name
            || selection.periods != [period]
            || args
                .flag("--compare")
                .is_some_and(|period| selection.comparative != [period])
            || (args.switch("--functional") && !selection.functional)
            || rounding_spec
                .as_ref()
                .is_some_and(|spec| selection.presentation.as_ref() != Some(spec))
        {
            return Err(saved_question_mismatch(
                "the requested definition, periods, accounting basis or rounding differs from the reported certificate",
            ));
        }
        (**selection).clone()
    } else {
        active_selection(&book, who, &cap, args, at, rounding_spec)?
    };
    let functional = selection.functional;
    ctx.out.at_prefix(&book, at);
    ctx.out.effective(format!("period:{period}"));
    let (report, certificate) = if let Some(source) = source {
        let bytes = source
            .canonical_bytes()
            .map_err(|error| Fail::Internal(format!("reported statement: {error}")))?;
        book.replay_report_artifact_for_with_history(
            who,
            &cap,
            &bytes,
            Some(&source.digest),
            fa::ReportArtifactExpectation::AsSupplied,
        )??;
        let fa::ReportOutput::CustomStatement(report) = book.replay_report(&cap, &source)?? else {
            return Err(Fail::Internal(
                "reported custom statement returned another family".into(),
            ));
        };
        (*report, certify.then_some(source))
    } else if certify {
        let certified = if functional {
            book.certify_functional_custom_statement(&cap, selection, Some(at))??
        } else {
            book.certify_custom_statement(&cap, selection, Some(at))??
        };
        let fa::ReportOutput::CustomStatement(report) = certified.report else {
            return Err(Fail::Internal(
                "custom statement certificate returned another family".into(),
            ));
        };
        (*report, Some(certified.certificate))
    } else if functional {
        (
            book.functional_custom_statement(&cap, selection, Some(at))??,
            None,
        )
    } else {
        (book.custom_statement(&cap, selection, Some(at))??, None)
    };
    // Complete rendering before publishing a retained certificate.
    let rendered = presentation(&book, &report)?;
    let retained = certificate
        .as_ref()
        .map(|certificate| {
            crate::notary::retain_report_certificate(&mut book, &ctx.files, args, certificate, &cap)
        })
        .transpose()?;
    let digest = certificate
        .as_ref()
        .map(|certificate| hex(&certificate.digest));
    emit(&ctx.out, &report, rendered, digest.as_deref());
    if let (Some(certificate), Some((bytes, retained))) = (certificate.as_ref(), retained) {
        crate::notary::emit_report_certificate(&ctx.out, args, certificate, &bytes, &retained);
    }
    Ok(())
}

fn saved_question_mismatch(message: &str) -> Fail {
    fa_journal::Refusal::new(
        fa::certificate::code::CERTIFICATE_INVALID,
        fa_journal::exit::VERIFICATION,
        message,
        "plan §12.5 (reported views preserve the complete issued statement selection)",
        "select the issued company definition and period; omit --compare, --functional and presentation options to inherit the saved selection",
    ).into()
}

fn rounding(args: &Args) -> Result<Option<fa::PresentationRoundingSpec>, Fail> {
    let Some(digits) = args.flag("--scale-digits") else {
        if ["--rounding", "--residual-line", "--residual-label"]
            .iter()
            .any(|flag| args.flag(flag).is_some())
        {
            return Err(usage("presentation options require --scale-digits", REPORT));
        }
        return Ok(None);
    };
    let digits = digits.parse().map_err(|_| {
        usage(
            "--scale-digits must be an integer from 0 through 38",
            REPORT,
        )
    })?;
    let name = args.require(
        "--rounding",
        "the registered presentation law, for example HalfEven",
    )?;
    let law = fa_money::RoundingLaw::from_name(name)
        .ok_or_else(|| usage("unknown rounding law", "--rounding HalfEven"))?;
    let spec = fa::PresentationRoundingSpec {
        rounding_law: law,
        scale_reduction_digits: digits,
        residual_line_code: args
            .require("--residual-line", "the explicit residual line code")?
            .into(),
        residual_line_label: args
            .require("--residual-label", "the explicit residual line label")?
            .into(),
    };
    spec.validate().map_err(|e| usage(e.to_string(), REPORT))?;
    Ok(Some(spec))
}

type Rendered = (
    crate::cli::StatementPresentation,
    Vec<(&'static str, Json)>,
    String,
);

fn presentation(book: &Book, report: &CustomStatementReport) -> Result<Rendered, Fail> {
    let units =
        crate::cli::units_at_known_at(book, fgdb_types::CommitSeq(report.statement.known_at));
    let units = units.as_ref();
    let functional = report.functional_unit.is_some();
    let exact = crate::cli::statement_presentation_basis(&report.statement, units, functional)?;
    let mut fields = vec![
        ("definition", s(&report.statement.definition_name)),
        (
            "version",
            Json::Int(report.statement.definition_version.into()),
        ),
        (
            "definition_digest",
            s(hex(&report.statement.definition_digest)),
        ),
        ("activation", s(format!("{:032x}", report.activation.0))),
        ("known_at", Json::Int(report.statement.known_at.into())),
        ("rounded", Json::Bool(report.presented.is_some())),
    ];
    let human = match &report.presented {
        None => "Exact company statement; no presentation rounding requested".into(),
        Some(presented) => {
            let lines = presented
                .lines
                .iter()
                .map(|line| {
                    let unit =
                        crate::cli::registered_unit_code(fa_money::UnitId(line.unit_id), units)?;
                    Ok(obj(vec![
                        ("code", s(&line.code)),
                        ("label", s(&line.label)),
                        ("unit", s(unit)),
                        (
                            "amounts",
                            Json::Arr(
                                line.presented_amounts
                                    .iter()
                                    .copied()
                                    .map(Json::Int)
                                    .collect(),
                            ),
                        ),
                        (
                            "rounding_errors",
                            Json::Arr(
                                line.rounding_errors
                                    .iter()
                                    .copied()
                                    .map(Json::Int)
                                    .collect(),
                            ),
                        ),
                        ("residual", Json::Bool(line.is_residual_line)),
                    ]))
                })
                .collect::<Result<Vec<_>, Fail>>()?;
            fields.extend([
                ("divisor", Json::Int(presented.divisor)),
                ("rounding_law", s(format!("{:?}", presented.rounding_law))),
                ("lines", Json::Arr(lines)),
            ]);
            format!(
                "Company statement presented as mantissas / {} under {:?}\n{}",
                presented.divisor,
                presented.rounding_law,
                presented
                    .lines
                    .iter()
                    .map(|line| format!(
                        "{} [{}] {}{}",
                        line.label,
                        line.unit_id,
                        line.presented_amounts
                            .iter()
                            .map(i128::to_string)
                            .collect::<Vec<_>>()
                            .join("  "),
                        if line.is_residual_line {
                            " (rounding residual)"
                        } else {
                            ""
                        }
                    ))
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        }
    };
    if report.presented.is_none() {
        fields.extend([
            ("divisor", Json::Null),
            ("rounding_law", Json::Null),
            ("lines", Json::Arr(Vec::new())),
        ]);
    }
    if let Some(unit) = report.functional_unit {
        fields.extend([
            ("functional", Json::Bool(true)),
            (
                "base_unit",
                s(crate::cli::registered_unit_code(unit, units)?),
            ),
            ("valuation_basis", s("retained-base-amounts")),
        ]);
    }
    Ok((exact, fields, human))
}

fn emit(
    out: &crate::cli::Out,
    report: &CustomStatementReport,
    (exact, fields, human): Rendered,
    certificate: Option<&str>,
) {
    out.event_with_certificate("statement", exact.0, &exact.1, certificate);
    out.event_with_certificate(
        if report.functional_unit.is_some() {
            "functional_custom_statement"
        } else {
            "custom_statement"
        },
        fields,
        &human,
        certificate,
    );
}

pub(crate) fn render(
    out: &crate::cli::Out,
    book: &Book,
    report: &CustomStatementReport,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    emit(out, report, presentation(book, report)?, certificate);
    Ok(())
}
