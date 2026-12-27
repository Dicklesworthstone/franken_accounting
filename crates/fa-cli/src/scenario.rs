//! `fa scenario fork|run|list|show|diff|discard` (plan §15.2, §15.6.5;
//! bead fa-k07b): counterfactual scenarios over a fixed trunk prefix.
//!
//! A scenario forks at a trunk sequence (HEAD by default), optionally names
//! the date its counterfactual starts and the documents its assumptions rest
//! on, and collects intents that run only in its materialization (a scratch
//! replay of the trunk prefix plus its intents, where every posting law runs
//! again). `fa scenario diff` is the ledger-level difference against trunk
//! as known at the fork: per (account, unit), exact. Trunk receives the
//! scenario's records, never its entries.

use fa_journal::refusal::{Refusal, code, exit};
use fa_model::Oid;
use fa_money::{Amount, UnitId};
use fgdb_types::CommitSeq;

use crate::args::Args;
use crate::cli::{
    Ctx, Fail, control_date, draft_intent, entry_review, hex, parse_json,
    plan_document_into_scenario, render_amount, usage,
};
use crate::json::{Json, obj, s};

const FORK_EXAMPLE: &str = "fa scenario fork but-for-breach --from 2025-07-01 [--periods as-recorded|open-for-scenario] [--at HEAD|<seq>] [--evidence <oid>]... --json";
const RUN_REVIEW_EXAMPLE: &str =
    "fa scenario run <name> --review <file> --digest <hex> --approval <vid> --json";
const DIFF_EXAMPLE: &str = "fa scenario diff but-for-breach --period FY2025-P12 [--activity] [--certify --request-out <new-file>] --json";

pub(crate) fn scenario_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let sub = args.positional.get(1).map(String::as_str);
    entry_review::refuse_paging(args, sub, "fa scenario show <name> --all")?;
    match sub {
        Some("fork") => fork(ctx, args),
        Some("run") => run_cmd(ctx, args),
        Some("list") => list(ctx, args),
        Some("show") => show(ctx, args),
        Some("diff") => diff(ctx, args),
        Some("discard") => discard(ctx, args),
        _ => Err(usage(
            "scenario has the subcommands fork, run, list, show, diff and discard",
            FORK_EXAMPLE,
        )),
    }
}

fn run_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let name = scenario_name(args, "run")?.to_string();
    let capability = ctx.capability(args, &["post"])?;
    fa_policy::require(
        &capability,
        fa_policy::Op::Post,
        "running an intent in a scenario",
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    if let Some(classes) = capability.classes()
        && !classes.contains(&fa_model::EntryClass::SCENARIO_CONTROL)
    {
        return Err(Fail::Refusal(fa_journal::policy::refusal(
            &fa_policy::Denial::OutOfScope {
                caveat: "classes",
                value: "ScenarioControl".into(),
            },
        )));
    }
    if args.flag("--review").is_some() {
        if args.flag("--intent").is_some() {
            return Err(usage(
                "pass either --review or --intent to `fa scenario run`, not both",
                RUN_REVIEW_EXAMPLE,
            ));
        }
        ctx.books.admit_current_before_input(args, &capability)?;
        let review = crate::cli::restore_post_review(ctx, args)?;
        let digest = review
            .proposal()
            .proposal_digest()
            .map_err(|e| Fail::Internal(format!("scenario review proposal digest: {e}")))?;
        let mut seen = std::collections::BTreeSet::new();
        let approvals = args
            .flag_all("--approval")
            .iter()
            .map(|raw| {
                let approval_vid = crate::cli::parse_vid(raw, "--approval")?;
                if !seen.insert(approval_vid) {
                    return Err(usage(
                        "the same --approval is supplied more than once",
                        RUN_REVIEW_EXAMPLE,
                    ));
                }
                Ok(fa_model::ApprovalRef {
                    approval_vid,
                    approved_digest: digest,
                })
            })
            .collect::<Result<Vec<_>, Fail>>()?;
        let intent = fa::PostIntent::new(review.proposal().clone(), approvals).map_err(|e| {
            usage(
                format!("cannot run this reviewed entry in a scenario: {e}"),
                RUN_REVIEW_EXAMPLE,
            )
        })?;
        let entry = fa_model::entry_vid(
            intent.proposal().book_id,
            &intent.proposal().principal_ref.0.to_le_bytes(),
            &intent.proposal().idempotency_key,
        );
        let mut book = ctx.books.open_admitted(args, |book| {
            book.admit_scenario_plan(&capability)??;
            Ok(())
        })?;
        let run = book.run_in_scenario(capability, &name, intent)??;
        ctx.out.at_book(&book)?;
        let recorded = &run.recorded;
        ctx.out.event(
            "scenario_run",
            vec![
                ("scenario", vid_hex(recorded.scenario)),
                ("name", s(&name)),
                ("control_entry", vid_hex(recorded.control_entry)),
                ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
                ("already_recorded", Json::Bool(recorded.already_recorded)),
                ("ordinal", Json::Int(run.ordinal as i128)),
                ("entry", vid_hex(entry)),
                ("rehearsed", Json::Bool(run.rehearsed.is_some())),
            ],
            &format!(
                "ran reviewed intent in scenario {name} as intent #{} (entry {:032x} in the scenario; trunk unchanged){}",
                run.ordinal,
                entry.0,
                if recorded.already_recorded {
                    "; already recorded"
                } else {
                    ""
                }
            ),
        );
        return Ok(());
    }
    if args.flag("--digest").is_some() || !args.flag_all("--approval").is_empty() {
        return Err(usage(
            "--digest and --approval require a sealed --review file (re-reading --intent reseals the description and changes the approved digest)",
            RUN_REVIEW_EXAMPLE,
        ));
    }
    let path = args.require("--intent", "entry.json (or - for stdin)")?;
    ctx.books.admit_current_before_input(args, &capability)?;
    let text = ctx.files.read_text(path)?;
    let doc = parse_json(path, &text)?;
    plan_document_into_scenario(ctx, args, &name, None, &doc)
}

fn scenario_name<'a>(args: &'a Args, sub: &str) -> Result<&'a str, Fail> {
    match args.positional.get(2) {
        Some(name) if args.positional.len() == 3 => Ok(name.as_str()),
        _ => Err(usage(
            format!("scenario {sub} takes exactly one scenario name"),
            format!("fa scenario {sub} <name>"),
        )),
    }
}

fn unknown(name: &str) -> Fail {
    Refusal::new(
        code::SCENARIO_UNKNOWN,
        exit::REFUSAL,
        format!("this book has no scenario named `{name}`"),
        "plan §15.2 (scenarios; bead fa-k07b)",
        format!(
            "list the book's scenarios with `fa scenario list --json`, or fork this one with `fa scenario fork {}`",
            fa_journal::refusal::command_word(name)
        ),
    )
    .at("scenario", name)
    .into()
}

fn vid_hex(v: fgdb_types::VId) -> Json {
    s(format!("{:032x}", v.0))
}

fn recorded_fields(
    name: &str,
    recorded: &fa_journal::ScenarioRecorded,
) -> Vec<(&'static str, Json)> {
    vec![
        ("scenario", vid_hex(recorded.scenario)),
        ("name", s(name)),
        ("control_entry", vid_hex(recorded.control_entry)),
        ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
        ("already_recorded", Json::Bool(recorded.already_recorded)),
    ]
}

/// One scenario as robot data.
fn scenario_json(view: &fa_journal::ScenarioView) -> Json {
    obj(vec![
        ("scenario", vid_hex(view.vid)),
        ("name", s(&view.body.name)),
        ("owner", vid_hex(view.body.owner)),
        ("state", s(view.state.name())),
        ("opened_at", Json::Int(i128::from(view.opened_at.0))),
        ("fork_at", Json::Int(i128::from(view.body.fork_at.0))),
        ("from", view.body.from.map_or(Json::Null, |d| s(d.render()))),
        ("period_rule", s(view.body.period_rule.name())),
        (
            "assumptions",
            Json::Arr(view.assumptions.iter().map(|o| s(hex(&o.0))).collect()),
        ),
        ("intents", Json::Int(view.intents.len() as i128)),
        (
            "discarded_at",
            view.discarded
                .as_ref()
                .map_or(Json::Null, |c| Json::Int(i128::from(c.recorded_at.0))),
        ),
    ])
}

/// One scenario as a listing prints it. Someone who picks a branch to read
/// learns here that it treats closed periods as open.
fn scenario_line(view: &fa_journal::ScenarioView) -> String {
    let opened = match view.body.from {
        Some(from) if view.body.period_rule.opens_periods() => {
            format!(", closed periods from {} treated as open", from.render())
        }
        _ => String::new(),
    };
    format!(
        "{} {} fork_at={} {} intent(s){opened}",
        view.body.name,
        view.state.name(),
        view.body.fork_at.0,
        view.intents.len()
    )
}

/// `--at HEAD|<seq>`: the trunk sequence to fork at (`None`: the head).
fn fork_at(args: &Args) -> Result<Option<CommitSeq>, Fail> {
    if args.flag_all("--at").len() > 1 {
        return Err(usage("scenario fork takes one --at", FORK_EXAMPLE));
    }
    match args.flag("--at") {
        None | Some("HEAD") => Ok(None),
        Some(text) => text
            .parse::<u64>()
            .map(|n| Some(CommitSeq(n)))
            .map_err(|_| {
                usage(
                    format!("--at `{text}` is neither HEAD nor a commit sequence"),
                    FORK_EXAMPLE,
                )
            }),
    }
}

fn fork(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let name = scenario_name(args, "fork")?.to_string();
    let at = fork_at(args)?;
    if args.flag_all("--from").len() > 1 {
        return Err(usage("scenario fork takes one --from", FORK_EXAMPLE));
    }
    let from = args
        .flag("--from")
        .map(|text| {
            fa_time::DateDay::parse(text)
                .map_err(|e| usage(format!("--from: {e}"), "--from YYYY-MM-DD"))
        })
        .transpose()?;
    if args.flag_all("--periods").len() > 1 {
        return Err(usage("scenario fork takes one --periods", FORK_EXAMPLE));
    }
    let period_rule = match args.flag("--periods") {
        None => fa_journal::scenario::ScenarioPeriodRule::AsRecorded,
        Some(raw) => fa_journal::scenario::ScenarioPeriodRule::from_name(raw).ok_or_else(|| {
            usage(
                format!("--periods `{raw}` is neither `as-recorded` nor `open-for-scenario`"),
                FORK_EXAMPLE,
            )
        })?,
    };
    let mut assumptions = Vec::new();
    for text in args.flag_all("--evidence") {
        assumptions.push(Oid(crate::document::hex32(text, "--evidence")?));
    }
    let capability = ctx.capability(args, &["post"])?;
    let mut book = ctx
        .books
        .open_admitted(args, |book| admit_scenario_control(book, &capability))?;
    let date = control_date(args, &book, &capability)?;
    let default_desc = format!("scenario {name}");
    let description = args.flag("--description").unwrap_or(&default_desc);
    // The notice below names recorded period states, which is a read. A bound
    // session reads them with its own token or not at all; a local operator
    // holds the book's keys.
    let reader = if ctx.out.is_bound() {
        capability.clone()
    } else {
        fa_journal::Capability::embedded(capability.holder(), &["read"])
            .map_err(|e| Fail::Internal(format!("the embedded read capability: {e}")))?
    };
    let recorded = book.open_scenario_with_rule(
        capability,
        &name,
        fa_journal::ScenarioFork {
            at,
            from,
            assumptions,
        },
        period_rule,
        date,
        description,
    )??;
    let fork_at = recorded.fork_at.ok_or_else(|| {
        Fail::Internal("open_scenario did not return its recorded fork sequence".into())
    })?;
    let notice = if recorded.period_rule.opens_periods()
        && let Some(from_day) = recorded.from
    {
        // Without read authority the notice states the rule alone.
        let states = book
            .recorded_period_states_at(&reader, fork_at, from_day)?
            .unwrap_or_default();
        Some(fa_journal::scenario::format_period_rule_notice(
            from_day, &states,
        ))
    } else {
        None
    };
    ctx.out.at_book(&book)?;
    let mut fields = recorded_fields(&name, &recorded);
    fields.push(("fork_at", Json::Int(i128::from(fork_at.0))));
    fields.push(("from", recorded.from.map_or(Json::Null, |d| s(d.render()))));
    fields.push(("period_rule", s(recorded.period_rule.name())));
    fields.push(("period_rule_notice", notice.as_ref().map_or(Json::Null, s)));
    fields.push((
        "assumptions",
        Json::Arr(recorded.assumptions.iter().map(|o| s(hex(&o.0))).collect()),
    ));
    let notice_suffix = notice
        .as_ref()
        .map_or_else(String::new, |n| format!("\n{n}"));
    ctx.out.event(
        "scenario_forked",
        fields,
        &format!(
            "scenario {name} {} at trunk sequence {}{} (record {}){notice_suffix}",
            if recorded.already_recorded {
                "was already forked"
            } else {
                "forked"
            },
            fork_at.0,
            recorded
                .from
                .map_or_else(String::new, |d| format!(", counterfactual from {d}")),
            recorded.recorded_at.0
        ),
    );
    Ok(())
}

const RECEIVERSHIP_EXAMPLE: &str =
    "fa book fork receivership --authority <order-oid> [--at HEAD|<seq>] --json";

/// `fa book fork receivership --authority <order> [--at HEAD|<seq>]` (plan
/// §15.6, "The trustee or receiver takes over"; fa-k07b): a book-scope legal
/// hold over everything recorded through the appointment sequence, on the
/// order's authority, then the `receivership` scenario forked at that
/// sequence with the order as its assumption document. The estate posts in
/// it with `--scenario receivership` until substrate branches land.
pub(crate) fn fork_receivership(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(2).map(String::as_str) {
        Some(fa_journal::RECEIVERSHIP) if args.positional.len() == 3 => {}
        _ => {
            return Err(usage(
                "book fork takes the branch `receivership` (plan §15.6); a counterfactual is `fa scenario fork <name>`",
                RECEIVERSHIP_EXAMPLE,
            ));
        }
    }
    let authority = match args.flag_all("--authority").as_slice() {
        [one] => Oid(crate::document::hex32(one, "--authority")?),
        [] => {
            return Err(usage(
                "a receivership rests on the appointing order: record it with `fa document add <order> --kind <Kind>` and pass its oid as --authority",
                RECEIVERSHIP_EXAMPLE,
            ));
        }
        _ => {
            return Err(usage(
                "book fork receivership takes one --authority",
                RECEIVERSHIP_EXAMPLE,
            ));
        }
    };
    let at = match args.flag_all("--at").as_slice() {
        [] | ["HEAD"] => None,
        [seq] => Some(CommitSeq(seq.parse::<u64>().map_err(|_| {
            usage(
                format!("--at `{seq}` is neither HEAD nor a commit sequence"),
                RECEIVERSHIP_EXAMPLE,
            )
        })?)),
        _ => {
            return Err(usage(
                "book fork receivership takes one --at",
                RECEIVERSHIP_EXAMPLE,
            ));
        }
    };
    let capability = ctx.capability(args, &["receivership", "hold", "post"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        let holder = capability.holder();
        let book_id = book.context().book_id;
        fa_policy::admit(
            &capability,
            &fa_policy::Intent {
                principal: holder,
                trunk: true,
                op: fa_policy::Op::Receivership,
                book: book_id,
                legs: &[],
            },
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        fa_policy::admit_class(
            &capability,
            &fa_policy::Intent {
                principal: holder,
                trunk: true,
                op: fa_policy::Op::Hold,
                book: book_id,
                legs: &[],
            },
            fa_model::EntryClass::HOLD_CONTROL,
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        admit_scenario_control(book, &capability)
    })?;
    let date = control_date(args, &book, &capability)?;
    let description = args
        .flag("--description")
        .unwrap_or(fa_journal::RECEIVERSHIP);
    let forked = book.fork_receivership(capability, authority, at, date, description)??;
    ctx.out.at_book(&book)?;
    let already = forked.hold.already_recorded && forked.branch.already_recorded;
    ctx.out.event(
        "receivership_forked",
        vec![
            ("appointment", Json::Int(i128::from(forked.appointment.0))),
            ("authority", s(hex(&authority.0))),
            ("hold_vid", vid_hex(forked.hold.hold)),
            (
                "hold_recorded_at",
                Json::Int(i128::from(forked.hold.recorded_at.0)),
            ),
            ("scenario", vid_hex(forked.branch.scenario)),
            ("branch", s(fa_journal::RECEIVERSHIP)),
            ("control_entry", vid_hex(forked.branch.control_entry)),
            (
                "recorded_at",
                Json::Int(i128::from(forked.branch.recorded_at.0)),
            ),
            ("already_recorded", Json::Bool(already)),
        ],
        &format!(
            "receivership {} at appointment sequence {}: legal hold {:032x} pins everything recorded through it; the estate posts with --scenario receivership and reads with --branch scenario:receivership",
            if already {
                "was already forked"
            } else {
                "forked"
            },
            forked.appointment.0,
            forked.hold.hold.0
        ),
    );
    Ok(())
}

fn list(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "scenario list takes no argument",
            "fa scenario list --json",
        ));
    }
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let book = ctx
        .books
        .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
    let scenarios = book.scenarios(&cap)??;
    ctx.out.at_book(&book)?;
    let human = if scenarios.is_empty() {
        "no scenarios in this book".to_string()
    } else {
        scenarios
            .iter()
            .map(scenario_line)
            .collect::<Vec<_>>()
            .join("\n")
    };
    ctx.out.event(
        "scenarios",
        vec![(
            "scenarios",
            Json::Arr(scenarios.iter().map(scenario_json).collect()),
        )],
        &human,
    );
    Ok(())
}

/// `fa branch list` (plan §15.3 Drafts and scenarios; fa-waow): every
/// branch of the book in one listing, the drafts by opening sequence and the
/// scenarios by forking sequence, as `fa draft list` and `fa scenario list`
/// show them.
pub(crate) fn branch_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str = "fa branch list --book <dir> --json";
    if args.positional.get(1).map(String::as_str) != Some("list") || args.positional.len() != 2 {
        return Err(usage("branch needs list", EXAMPLE));
    }
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let book = ctx
        .books
        .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
    let drafts = book.drafts(&cap)??;
    let scenarios = book.scenarios(&cap)??;
    ctx.out.at_book(&book)?;
    let mut human: Vec<String> = drafts
        .iter()
        .map(|d| {
            format!(
                "draft    {} {} {} intent(s)",
                d.body.name,
                d.state.name(),
                d.intents.len()
            )
        })
        .chain(
            scenarios
                .iter()
                .map(|v| format!("scenario {}", scenario_line(v))),
        )
        .collect();
    if human.is_empty() {
        human.push("no drafts or scenarios in this book (trunk only)".to_string());
    }
    ctx.out.event(
        "branches",
        vec![
            (
                "drafts",
                Json::Arr(drafts.iter().map(crate::cli::draft_json).collect()),
            ),
            (
                "scenarios",
                Json::Arr(scenarios.iter().map(scenario_json).collect()),
            ),
        ],
        &human.join("\n"),
    );
    Ok(())
}

fn show(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let name = scenario_name(args, "show")?.to_string();
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let book = ctx
        .books
        .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
    let view = book.scenario(&cap, &name)??.ok_or_else(|| unknown(&name))?;
    let total = view.intents.len();
    let page = entry_review::page(args, total, "scenario show", &name)?;
    let proposals: Vec<&fa_model::EntryPayload> = view
        .intents
        .iter()
        .map(fa_journal::PlannedIntent::reviewed_proposal)
        .collect();
    // A scenario's entries are judged in its own materialization, never
    // against today's trunk, so no dry-run warnings are computed here.
    let entries = book.review_entries(&cap, fa_model::Id128::TRUNK, &proposals, 0..0)??;
    let notice = if view.body.period_rule.opens_periods()
        && let Some(from_day) = view.body.from
    {
        let states = book.recorded_period_states_at(&cap, view.body.fork_at, from_day)??;
        Some(fa_journal::scenario::format_period_rule_notice(
            from_day, &states,
        ))
    } else {
        None
    };
    ctx.out.at_book(&book)?;
    let mut intents = Vec::with_capacity(page.len());
    let mut lines = vec![format!(
        "scenario {name}: {}, forked at trunk sequence {}, {total} intent(s)",
        view.state.name(),
        view.body.fork_at.0,
    )];
    lines.extend(notice.clone());
    for index in page.clone() {
        let (json, text) = draft_intent(&book, index, &view.intents[index], &entries[index])?;
        intents.push(json);
        lines.extend(text);
    }
    lines.extend(entry_review::omitted_line(
        &page,
        total,
        "scenario show",
        &name,
    ));
    let mut detail_fields = vec![
        ("scenario", scenario_json(&view)),
        ("intents", Json::Arr(intents)),
    ];
    detail_fields.extend(entry_review::page_fields(&page, total));
    detail_fields.push(("period_rule_notice", notice.as_ref().map_or(Json::Null, s)));
    ctx.out
        .event("scenario_detail", detail_fields, &lines.join("\n"));
    Ok(())
}

fn diff(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let name = scenario_name(args, "diff")?.to_string();
    let periods: Vec<String> = args
        .flag_all("--period")
        .into_iter()
        .map(str::to_string)
        .collect();
    if periods.is_empty() {
        return Err(usage(
            "scenario diff needs at least one --period",
            DIFF_EXAMPLE,
        ));
    }
    let activity = args.switch("--activity");
    let who = ctx.principal(args);
    // Certifying publishes a retained certificate: read and produce.
    let request_output = args.flag("--request-out");
    let cert_output = args.flag("--certificate-out");
    if args.flag_all("--request-out").len() > 1
        || request_output.is_some_and(|path| path.is_empty() || path == "-")
        || request_output
            .zip(cert_output)
            .is_some_and(|(req, cert)| ctx.files.resolve(req) == ctx.files.resolve(cert))
    {
        return Err(usage(
            "--request-out names one new file distinct from --certificate-out",
            DIFF_EXAMPLE,
        ));
    }
    if let Some(path) = cert_output
        && (path.is_empty() || path == "-")
    {
        return Err(usage(
            "--certificate-out names a new file; - is not an output file",
            "use --certify to receive the complete certificate as hex on stdout",
        ));
    }
    let certify = args.switch("--certify") || cert_output.is_some() || request_output.is_some();
    let ops: &[&str] = if certify {
        &["read", "produce"]
    } else {
        &["read"]
    };
    let cap = ctx.capability(args, ops)?;
    let mut book = ctx.books.open_admitted(args, |book| {
        if certify {
            crate::cli::admit_direct_certification(
                book,
                &cap,
                "certifying or retaining a scenario diff",
            )?;
        }
        crate::rea::admit_read(book, who, &cap)?;
        if certify {
            for (flag, kind, path) in [
                (
                    "--request-out",
                    "scenario verification request",
                    request_output,
                ),
                ("--certificate-out", "certificate", cert_output),
            ] {
                if let Some(path) = path
                    && std::fs::symlink_metadata(ctx.files.resolve(path)).is_ok()
                {
                    return Err(usage(
                        format!(
                            "{kind} file {path} already exists; an existing path is never overwritten"
                        ),
                        format!("choose a new {flag} path"),
                    ));
                }
            }
        }
        Ok(())
    })?;
    if !certify {
        let diff = book.scenario_diff(&cap, &name, &periods, activity)??;
        ctx.out.at_book(&book)?;
        return render_scenario_diff(&ctx.out, &book, &diff, None);
    }
    let certified = book.certify_scenario_diff(who, &cap, &name, &periods, activity)??;
    let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
    let bytes = artifact.canonical_bytes()?;
    let question = request_output
        .map(|_| book.scenario_math_request_for_diff(&cap, &certified.report))
        .transpose()?
        .transpose()?;
    let retained = book.retain_scenario_diff(who, &cap, &certified.certificate)??;
    if let (Some(path), Some(question)) = (request_output, question.as_deref()) {
        crate::cli::write_new_output_file(
            &ctx.files,
            path,
            question,
            "scenario verification request",
            "--request-out",
        )?;
    }
    if let Some(path) = cert_output {
        crate::cli::write_new_output_file(
            &ctx.files,
            path,
            &bytes,
            "certificate",
            "--certificate-out",
        )?;
    }
    ctx.out.at_book(&book)?;
    let digest = hex(artifact.digest());
    render_scenario_diff(&ctx.out, &book, &certified.report, Some(&digest))?;
    crate::notary::emit_report_artifact(
        &ctx.out,
        args,
        &artifact,
        certified.report.output_format(),
        &bytes,
        &retained,
    );
    Ok(())
}

/// The `scenario_diff` event: from `fa scenario diff`, and from `fa replay`
/// of its certificate (`certificate` names it in the envelope).
pub(crate) fn render_scenario_diff(
    out: &crate::cli::Out,
    book: &fa::Book,
    diff: &fa::ScenarioDiff,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let name = &diff.name;
    let activity = diff.activity;
    let units = crate::cli::units_at_known_at(book, diff.fork_at);
    let units = units.as_ref();
    let money =
        |unit: u32, mantissa: i128| render_amount(Amount::new(UnitId(unit), mantissa), units);
    let mut rows = Vec::with_capacity(diff.rows.len());
    let mut human = vec![format!(
        "scenario {name} vs trunk at sequence {} over {}{}: {} changed row(s)",
        diff.fork_at.0,
        diff.periods.join(", "),
        if activity { " (activity)" } else { "" },
        diff.rows.len()
    )];
    let period_notice = diff.period_rule_notice();
    if let Some(notice) = &period_notice {
        human.push(notice.clone());
    }
    for row in &diff.rows {
        let delta = money(row.unit_id, row.delta)?;
        let pending_delta = money(row.unit_id, row.pending_delta)?;
        let pending = if row.pending_delta == 0 {
            String::new()
        } else {
            format!("  (pending {pending_delta})")
        };
        human.push(format!(
            "  {:<12} {:>20}  {}{pending}",
            row.code, delta, row.name
        ));
        rows.push(obj(vec![
            ("account", vid_hex(row.account)),
            ("code", s(&row.code)),
            ("name", s(&row.name)),
            ("trunk_debits", s(money(row.unit_id, row.trunk_debits)?)),
            ("trunk_credits", s(money(row.unit_id, row.trunk_credits)?)),
            (
                "scenario_debits",
                s(money(row.unit_id, row.scenario_debits)?),
            ),
            (
                "scenario_credits",
                s(money(row.unit_id, row.scenario_credits)?),
            ),
            ("delta", s(delta)),
            (
                "trunk_debits_pending",
                s(money(row.unit_id, row.trunk_debits_pending)?),
            ),
            (
                "trunk_credits_pending",
                s(money(row.unit_id, row.trunk_credits_pending)?),
            ),
            (
                "scenario_debits_pending",
                s(money(row.unit_id, row.scenario_debits_pending)?),
            ),
            (
                "scenario_credits_pending",
                s(money(row.unit_id, row.scenario_credits_pending)?),
            ),
            ("pending_delta", s(pending_delta)),
        ]));
    }
    let diff_fields = vec![
        ("scenario", vid_hex(diff.scenario)),
        ("name", s(&diff.name)),
        ("fork_at", Json::Int(i128::from(diff.fork_at.0))),
        ("from", diff.from.map_or(Json::Null, |d| s(d.render()))),
        ("period_rule", s(diff.period_rule.name())),
        (
            "period_rule_notice",
            period_notice.as_ref().map_or(Json::Null, s),
        ),
        (
            "recorded_period_states",
            period_notice.as_ref().map_or(Json::Null, |_| {
                Json::Arr(
                    diff.recorded_period_states
                        .iter()
                        .map(|(code, state)| {
                            obj(vec![("period", s(code)), ("state", s(state.name()))])
                        })
                        .collect(),
                )
            }),
        ),
        (
            "assumptions",
            Json::Arr(diff.assumptions.iter().map(|o| s(hex(&o.0))).collect()),
        ),
        ("periods", Json::Arr(diff.periods.iter().map(s).collect())),
        ("activity", Json::Bool(diff.activity)),
        ("intents", Json::Int(diff.intents as i128)),
        ("body_digest", s(hex(&diff.body_digest))),
        ("intents_digest", s(hex(&diff.intents_digest))),
        ("seq_map_digest", s(hex(&diff.seq_map_digest))),
        (
            "scenario_known_at",
            Json::Int(i128::from(diff.scenario_known_at.0)),
        ),
        ("rows", Json::Arr(rows)),
    ];
    out.event_with_certificate("scenario_diff", diff_fields, &human.join("\n"), certificate);
    Ok(())
}

fn discard(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let name = scenario_name(args, "discard")?.to_string();
    let capability = ctx.capability(args, &["post"])?;
    let mut book = ctx
        .books
        .open_admitted(args, |book| admit_scenario_control(book, &capability))?;
    let date = control_date(args, &book, &capability)?;
    let default_desc = format!("discard scenario {name}");
    let description = args
        .flag("--reason")
        .or_else(|| args.flag("--description"))
        .unwrap_or(&default_desc);
    let recorded = book.discard_scenario(capability, &name, date, description)??;
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "scenario_discarded",
        recorded_fields(&name, &recorded),
        &format!(
            "scenario {name} {} (record {}); its history is kept",
            if recorded.already_recorded {
                "was already discarded"
            } else {
                "discarded"
            },
            recorded.recorded_at.0
        ),
    );
    Ok(())
}

/// Authority before any book observation for `ScenarioControl` mutations
/// (matching `fa_journal::scenario::admit`, doctrine 8).
fn admit_scenario_control(book: &fa::Book, capability: &fa_policy::Capability) -> Result<(), Fail> {
    fa_policy::admit_class(
        capability,
        &fa_policy::Intent {
            principal: capability.holder(),
            trunk: false,
            op: fa_policy::Op::Post,
            book: book.context().book_id,
            legs: &[],
        },
        fa_model::EntryClass::SCENARIO_CONTROL,
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.admit_current(capability)??;
    Ok(())
}
