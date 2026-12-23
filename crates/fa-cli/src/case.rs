//! `fa case open|determine|rehearse|approve|post|disclose|close|show|list|diff`
//! (plan §8.3, Appendix B
//! `OpenRestatementCase`; bead fa-75j4): restatement cases, the control
//! objects that make a material correction legal in a `Closed` or `Locked`
//! period.
//!
//! A case is opened over the periods it affects (`Proposed`), and its
//! determination (for a `Restatement`, the non-reliance determination that
//! starts the Item 4.02 clock) is journaled with its day and authority
//! document (`Determined`). It is rehearsed on a scenario whose diff
//! certificate is replayed, retained and attached (`Rehearsed`). Two Human
//! approvers who planned none of its entries approve its effect manifest
//! (`Approved`). Its entries post in one batch (`Posted`), a reviewed
//! Disclosure document discloses it (`Disclosed`), and it closes (`Closed`).
//! `fa case diff` shows the rehearsed diff, and with `--statements` what the
//! Post changed in the affected periods' statements.

use fa_journal::{CaseKind, CaseRecorded, CaseView, Determination};
use fa_model::Oid;
use fa_time::DateDay;

use crate::args::Args;
use crate::cli::{Ctx, Fail, control_date, hex, usage};
use crate::json::{Json, obj, s};

mod equity;

const OPEN_EXAMPLE: &str = "fa case open --kind Restatement|Revision|PriorPeriodAdjustment|PolicyChangeRetrospective --periods <code>[,<code>]... [--narrative <oid>] [--determined-on YYYY-MM-DD --authority <oid>] [--key K] --json";
const DETERMINE_EXAMPLE: &str =
    "fa case determine <case> --on YYYY-MM-DD --authority <oid> [--key K] --json";
const APPROVE_EXAMPLE: &str = "fa case approve <case> --dry-run --json (prints the manifest digest); fa approve --proposal <digest> --sign-key <key file> --as <approver> (twice); fa case approve <case> --approval <vid> --approval <vid> --json";
const DISCLOSE_EXAMPLE: &str = "fa case disclose <case> --document <oid> --certificate <digest>... [--key K] [--date YYYY-MM-DD] --json  (first run fa case diff <case> --statements --certify; the Disclosure document needs another principal's review)";
const CLOSE_EXAMPLE: &str = "fa case close <case> [--key K] [--date YYYY-MM-DD] --json";
const POST_EXAMPLE: &str = "fa case post <case> [--key K] [--date YYYY-MM-DD] --json  (after fa case approve; needs restate and post)";
const REHEARSE_EXAMPLE: &str = "fa case rehearse <case> --certificate <scenario-diff-certificate> [--key K] --json  (fa scenario diff <name> --period <code> --certificate-out <file> writes one)";
const DIFF_EXAMPLE: &str = "fa case diff <case> --json  (the as-reported vs as-restated diff its rehearsal retained, replayed)";
const STATEMENTS_EXAMPLE: &str = "fa case diff <case> --statements [--certify] --json  (first issuance, else first Lock, versus the case Post; an unreported Revision explicitly shows only the Post's own effect)";

pub(crate) fn case_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let sub = args.positional.get(1).map(String::as_str);
    // The statement diffs are diff's alone: another subcommand would ignore
    // either switch, so it is refused rather than silently dropped.
    if sub != Some("diff")
        && let Some(switch) = ["--statements", "--equity", "--certify"]
            .into_iter()
            .find(|switch| args.switch(switch))
    {
        return Err(usage(
            format!(
                "{switch} belongs to fa case diff, not fa case {}",
                sub.unwrap_or("")
            ),
            STATEMENTS_EXAMPLE,
        ));
    }
    if !(sub == Some("diff") && args.switch("--statements"))
        && let Some(flag) = ["--definition", "--render", "--out", "--fmd-bin"]
            .into_iter()
            .find(|flag| !args.flag_all(flag).is_empty())
    {
        return Err(usage(
            format!("{flag} belongs to fa case diff --statements"),
            STATEMENTS_EXAMPLE,
        ));
    }
    equity::validate_options(args, sub)?;
    match sub {
        Some("open") => open(ctx, args),
        Some("determine") => determine(ctx, args),
        Some("rehearse") => rehearse(ctx, args),
        Some("approve") => approve(ctx, args),
        Some("post") => post(ctx, args),
        Some("disclose") => disclose(ctx, args),
        Some("close") => close(ctx, args),
        Some("show") => show(ctx, args),
        Some("list") => list(ctx, args),
        Some("diff") => diff(ctx, args),
        _ => Err(usage(
            "case needs open, determine, rehearse, approve, post, disclose, close, show, list or diff",
            OPEN_EXAMPLE,
        )),
    }
}

fn one_flag<'a>(args: &'a Args, flag: &str, example: &str) -> Result<Option<&'a str>, Fail> {
    if args.flag_all(flag).len() > 1 {
        return Err(usage(format!("{flag} is given once"), example));
    }
    Ok(args.flag(flag))
}

fn document(text: &str, flag: &str) -> Result<Oid, Fail> {
    crate::document::hex32(text, flag).map(Oid)
}

fn day(text: &str, flag: &str, example: &str) -> Result<DateDay, Fail> {
    DateDay::parse(text).map_err(|e| usage(format!("{flag} `{text}`: {e:?}"), example))
}

fn ordinal(args: &Args, sub: &str, example: &str) -> Result<u32, Fail> {
    match (args.positional.get(2), args.positional.len()) {
        (Some(text), 3) => text.parse::<u32>().ok().filter(|n| *n > 0).ok_or_else(|| {
            usage(
                format!("case {sub}: `{text}` is not a case number"),
                example,
            )
        }),
        _ => Err(usage(
            format!("case {sub} takes exactly one case number"),
            example,
        )),
    }
}

/// One case as robot data.
fn case_json(view: &CaseView) -> Json {
    let body = &view.body;
    let vid = |v: fgdb_types::VId| s(format!("{:032x}", v.0));
    obj(vec![
        ("case", Json::Int(i128::from(body.ordinal))),
        ("vid", vid(view.vid)),
        ("kind", s(body.kind.name())),
        ("state", s(view.state.name())),
        ("periods", Json::Arr(body.periods.iter().map(s).collect())),
        (
            "narrative",
            body.narrative.map_or(Json::Null, |d| s(hex(&d.0))),
        ),
        (
            "determination",
            view.determination.map_or(Json::Null, |d| {
                obj(vec![
                    ("day", s(d.day.render())),
                    ("authority", s(hex(&d.authority.0))),
                ])
            }),
        ),
        (
            "rehearsal",
            view.rehearsal.as_ref().map_or(Json::Null, |r| {
                obj(vec![
                    ("scenario", s(&r.scenario)),
                    ("certificate", s(hex(&r.certificate))),
                    ("fork_at", Json::Int(i128::from(r.fork_at.0))),
                    ("periods", Json::Arr(r.periods.iter().map(s).collect())),
                    (
                        "intents",
                        Json::Arr(r.intents.iter().map(|v| vid(*v)).collect()),
                    ),
                ])
            }),
        ),
        (
            "approval",
            view.approval.as_ref().map_or(Json::Null, |a| {
                obj(vec![
                    (
                        "digest",
                        a.manifest.digest().map_or(Json::Null, |d| s(hex(&d))),
                    ),
                    ("entries", manifest_entries(&a.manifest)),
                    (
                        "approvals",
                        Json::Arr(a.approvals.iter().map(|r| vid(r.approval_vid)).collect()),
                    ),
                ])
            }),
        ),
        (
            "posted",
            Json::Arr(
                view.posted
                    .iter()
                    .map(|p| {
                        obj(vec![
                            ("plan", vid(p.plan)),
                            ("entry", vid(p.entry)),
                            ("entry_digest", s(hex(&p.entry_digest))),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "disclosure",
            view.disclosure.as_ref().map_or(Json::Null, |d| {
                obj(vec![
                    ("document", s(hex(&d.document.0))),
                    ("attestation", vid(d.attestation)),
                    ("post", d.post.map_or(Json::Null, |post| vid(post.entry))),
                    (
                        "posted_at",
                        d.post
                            .map_or(Json::Null, |post| Json::Int(i128::from(post.recorded_at.0))),
                    ),
                    (
                        "comparisons",
                        Json::Arr(d.comparisons.iter().map(|digest| s(hex(digest))).collect()),
                    ),
                ])
            }),
        ),
        (
            "transitions",
            Json::Arr(
                view.transitions
                    .iter()
                    .map(|t| {
                        obj(vec![
                            ("from", t.from.map_or(Json::Null, |f| s(f.name()))),
                            ("to", s(t.to.name())),
                            ("control_entry", vid(t.control_entry)),
                            ("recorded_at", Json::Int(i128::from(t.recorded_at.0))),
                            ("principal", vid(t.principal)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

fn manifest_entries(manifest: &fa_journal::CaseManifest) -> Json {
    Json::Arr(
        manifest
            .entries
            .iter()
            .map(|e| {
                obj(vec![
                    ("plan", s(format!("{:032x}", e.plan.0))),
                    ("intent", s(hex(&e.intent))),
                    ("planner", s(format!("{:032x}", e.planner.0))),
                ])
            })
            .collect(),
    )
}

fn line(view: &CaseView) -> String {
    format!(
        "case {} {} {} over {}{}",
        view.body.ordinal,
        view.body.kind.name(),
        view.state.name(),
        view.body.periods.join(", "),
        view.determination
            .map_or_else(String::new, |d| format!(" (determined {})", d.day.render()))
    )
}

fn recorded(ctx: &mut Ctx<'_>, event: &str, done: &CaseRecorded, verb: &str) {
    ctx.out.event(
        event,
        vec![
            ("case", case_json(&done.case)),
            ("control_entry", s(format!("{:032x}", done.control_entry.0))),
            ("recorded_at", Json::Int(i128::from(done.recorded_at.0))),
            ("already_recorded", Json::Bool(done.already_recorded)),
        ],
        &format!(
            "{}{} (record {})",
            if done.already_recorded {
                format!("already {verb}: ")
            } else {
                format!("{verb}: ")
            },
            line(&done.case),
            done.recorded_at.0
        ),
    );
}

fn open(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "case open takes no positional argument",
            OPEN_EXAMPLE,
        ));
    }
    for flag in [
        "--kind",
        "--narrative",
        "--determined-on",
        "--authority",
        "--key",
        "--date",
    ] {
        one_flag(args, flag, OPEN_EXAMPLE)?;
    }
    let names = CaseKind::ALL.map(CaseKind::name).join("|");
    let kind_text = args
        .flag("--kind")
        .ok_or_else(|| usage("case open needs --kind", OPEN_EXAMPLE))?;
    let kind = CaseKind::parse(kind_text).ok_or_else(|| {
        usage(
            format!("--kind `{kind_text}` is not a registered case kind"),
            format!("--kind {names}"),
        )
    })?;
    let periods: Vec<String> = args
        .flag_all("--periods")
        .iter()
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect();
    if periods.is_empty() {
        return Err(usage(
            "case open needs --periods naming the periods the case affects",
            OPEN_EXAMPLE,
        ));
    }
    let narrative = args
        .flag("--narrative")
        .map(|t| document(t, "--narrative"))
        .transpose()?;
    let determination = match (args.flag("--determined-on"), args.flag("--authority")) {
        (None, None) => None,
        (Some(on), Some(authority)) => Some(Determination {
            day: day(on, "--determined-on", OPEN_EXAMPLE)?,
            authority: document(authority, "--authority")?,
        }),
        _ => {
            return Err(usage(
                "a determination at open names both --determined-on and --authority",
                OPEN_EXAMPLE,
            ));
        }
    };
    let key = match args.flag("--key") {
        Some(key) => key.to_string(),
        // The request itself: the same command opens the same case once.
        None => {
            let mut sorted = periods.clone();
            sorted.sort();
            sorted.dedup();
            hex(&fa_model::domain_digest(
                b"fa-cli:case-open-key:v1",
                &[
                    &[kind.tag()],
                    sorted.join(",").as_bytes(),
                    narrative.as_ref().map_or(&[][..], |d| &d.0[..]),
                    &determination.map_or_else(Vec::new, |d| {
                        let mut b = d.day.0.to_le_bytes().to_vec();
                        b.extend_from_slice(&d.authority.0);
                        b
                    }),
                ],
            ))
        }
    };
    let capability = ctx.capability(args, &["restate"])?;
    let mut book = ctx
        .books
        .open_admitted(args, |book| admit_case_control(book, &capability))?;
    let date = control_date(args, &book, &capability)?;
    let done = book.open_case(
        capability,
        kind,
        periods,
        narrative,
        determination,
        date,
        key.as_bytes(),
    )??;
    ctx.out.at_book(&book)?;
    recorded(ctx, "case_opened", &done, "opened");
    Ok(())
}

fn determine(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let ordinal = ordinal(args, "determine", DETERMINE_EXAMPLE)?;
    for flag in ["--on", "--authority", "--key", "--date"] {
        one_flag(args, flag, DETERMINE_EXAMPLE)?;
    }
    let on = args
        .flag("--on")
        .ok_or_else(|| usage("case determine needs --on <day>", DETERMINE_EXAMPLE))?;
    let authority = args.flag("--authority").ok_or_else(|| {
        usage(
            "case determine needs --authority <oid>: the document that records who determined it",
            DETERMINE_EXAMPLE,
        )
    })?;
    let determination = Determination {
        day: day(on, "--on", DETERMINE_EXAMPLE)?,
        authority: document(authority, "--authority")?,
    };
    let key = match args.flag("--key") {
        Some(key) => key.to_string(),
        None => hex(&fa_model::domain_digest(
            b"fa-cli:case-determine-key:v1",
            &[
                &ordinal.to_le_bytes(),
                &determination.day.0.to_le_bytes(),
                &determination.authority.0,
            ],
        )),
    };
    let capability = ctx.capability(args, &["restate"])?;
    let mut book = ctx
        .books
        .open_admitted(args, |book| admit_case_control(book, &capability))?;
    let date = control_date(args, &book, &capability)?;
    let done = book.determine_case(capability, ordinal, determination, date, key.as_bytes())??;
    ctx.out.at_book(&book)?;
    recorded(ctx, "case_determined", &done, "determined");
    Ok(())
}

fn rehearse(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let ordinal = ordinal(args, "rehearse", REHEARSE_EXAMPLE)?;
    for flag in ["--certificate", "--key", "--date"] {
        one_flag(args, flag, REHEARSE_EXAMPLE)?;
    }
    let path = args.flag("--certificate").ok_or_else(|| {
        usage(
            "case rehearse needs --certificate <file>: the scenario's diff certificate",
            REHEARSE_EXAMPLE,
        )
    })?;
    // Authority before any read of the certificate file or the book.
    let capability = ctx.capability(args, &["restate", "read", "produce"])?;
    let mut certificate = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_case_control(book, &capability)?;
        crate::cli::admit_whole_book_read(
            book,
            &capability,
            &[fa_policy::Op::Restate, fa_policy::Op::Produce],
            "rehearsing a restatement case",
        )?;
        certificate = Some(fa::ScenarioDiffCertificate::decode(
            &ctx.files.read_bytes(path)?,
        )?);
        Ok(())
    })?;
    let certificate = certificate.ok_or_else(|| {
        Fail::Internal("scenario diff certificate missing after admission".into())
    })?;
    let key = match args.flag("--key") {
        Some(key) => key.to_string(),
        None => hex(&fa_model::domain_digest(
            b"fa-cli:case-rehearse-key:v1",
            &[&ordinal.to_le_bytes(), certificate.digest()],
        )),
    };
    let date = control_date(args, &book, &capability)?;
    let done = book.rehearse_case(capability, ordinal, &certificate, date, key.as_bytes())??;
    ctx.out.at_book(&book)?;
    recorded(ctx, "case_rehearsed", &done, "rehearsed");
    Ok(())
}

fn approve(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let ordinal = ordinal(args, "approve", APPROVE_EXAMPLE)?;
    for flag in ["--key", "--date"] {
        one_flag(args, flag, APPROVE_EXAMPLE)?;
    }
    let approvals = args.flag_all("--approval");
    let dry_run = args.switch("--dry-run");
    if dry_run == !approvals.is_empty() {
        return Err(usage(
            "case approve takes --dry-run (to print the manifest) or --approval <vid> (to commit), not both",
            APPROVE_EXAMPLE,
        ));
    }
    let capability = ctx.capability(args, &["restate", "read"])?;
    if dry_run {
        let who = ctx.principal(args);
        let book = ctx
            .books
            .open_admitted(args, |book| crate::rea::admit_read(book, who, &capability))?;
        let manifest = book.case_manifest(&capability, ordinal)??;
        let digest = manifest
            .digest()
            .map_err(|e| Fail::Internal(e.to_string()))?;
        ctx.out.at_book(&book)?;
        let preparers: Vec<Json> = manifest
            .preparers()
            .iter()
            .map(|p| s(format!("{:032x}", p.0)))
            .collect();
        ctx.out.event(
            "case_manifest",
            vec![
                ("case", Json::Int(i128::from(ordinal))),
                ("digest", s(hex(&digest))),
                ("entries", manifest_entries(&manifest)),
                ("preparers", Json::Arr(preparers)),
            ],
            &format!(
                "case {ordinal}'s manifest: {} entr{}; digest {}\nTwo Human approvers who planned none of them approve it with `fa approve --proposal {} --sign-key <key file>`; then `fa case approve {ordinal} --approval <vid> --approval <vid>`",
                manifest.entries.len(),
                if manifest.entries.len() == 1 { "y" } else { "ies" },
                hex(&digest),
                hex(&digest)
            ),
        );
        return Ok(());
    }
    let approvals = approvals
        .iter()
        .map(|v| crate::cli::parse_vid(v, "--approval"))
        .collect::<Result<Vec<_>, Fail>>()?;
    let key = match args.flag("--key") {
        Some(key) => key.to_string(),
        None => {
            let mut sorted = approvals.clone();
            sorted.sort_unstable();
            let mut parts: Vec<Vec<u8>> = vec![ordinal.to_le_bytes().to_vec()];
            parts.extend(sorted.iter().map(|v| v.0.to_le_bytes().to_vec()));
            let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            hex(&fa_model::domain_digest(
                b"fa-cli:case-approve-key:v1",
                &refs,
            ))
        }
    };
    let mut book = ctx
        .books
        .open_admitted(args, |book| admit_case_control(book, &capability))?;
    let date = control_date(args, &book, &capability)?;
    let done = book.approve_case(capability, ordinal, approvals, date, key.as_bytes())??;
    ctx.out.at_book(&book)?;
    recorded(ctx, "case_approved", &done, "approved");
    Ok(())
}

fn post(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let ordinal = ordinal(args, "post", POST_EXAMPLE)?;
    for flag in ["--key", "--date"] {
        one_flag(args, flag, POST_EXAMPLE)?;
    }
    let capability = ctx.capability(args, &["restate", "post", "read"])?;
    let key = match args.flag("--key") {
        Some(key) => key.to_string(),
        None => hex(&fa_model::domain_digest(
            b"fa-cli:case-post-key:v1",
            &[&ordinal.to_le_bytes()],
        )),
    };
    let mut book = ctx
        .books
        .open_admitted(args, |book| admit_case_control(book, &capability))?;
    let date = control_date(args, &book, &capability)?;
    let done = book.post_case(capability, ordinal, date, key.as_bytes())??;
    ctx.out.at_book(&book)?;
    recorded(ctx, "case_posted", &done, "posted");
    Ok(())
}

fn disclose(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let ordinal = ordinal(args, "disclose", DISCLOSE_EXAMPLE)?;
    for flag in ["--document", "--key", "--date"] {
        one_flag(args, flag, DISCLOSE_EXAMPLE)?;
    }
    let text = args.flag("--document").ok_or_else(|| {
        usage(
            "case disclose needs --document <oid>: the reviewed Disclosure document",
            DISCLOSE_EXAMPLE,
        )
    })?;
    let disclosure = document(text, "--document")?;
    let comparisons = args
        .flag_all("--certificate")
        .into_iter()
        .map(|text| {
            crate::cli::parse_digest(text.strip_prefix("C:").unwrap_or(text), "--certificate")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let key = match args.flag("--key") {
        Some(key) => key.to_string(),
        None => hex(&fa_model::domain_digest(
            b"fa-cli:case-disclose-key:v1",
            &[&ordinal.to_le_bytes(), &disclosure.0],
        )),
    };
    let capability = ctx.capability(args, &["restate", "read"])?;
    let mut book = ctx
        .books
        .open_admitted(args, |book| equity::admit_disclosure(book, &capability))?;
    let equity = equity::disclosure_comparisons(&ctx.files, args)?;
    let date = control_date(args, &book, &capability)?;
    let done = book.disclose_case_with_equity(
        capability,
        ordinal,
        disclosure,
        &comparisons,
        &equity,
        date,
        key.as_bytes(),
    )??;
    ctx.out.at_book(&book)?;
    recorded(ctx, "case_disclosed", &done, "disclosed");
    Ok(())
}

fn close(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let ordinal = ordinal(args, "close", CLOSE_EXAMPLE)?;
    for flag in ["--key", "--date"] {
        one_flag(args, flag, CLOSE_EXAMPLE)?;
    }
    let key = match args.flag("--key") {
        Some(key) => key.to_string(),
        None => hex(&fa_model::domain_digest(
            b"fa-cli:case-close-key:v1",
            &[&ordinal.to_le_bytes()],
        )),
    };
    let capability = ctx.capability(args, &["restate", "read"])?;
    let mut book = ctx
        .books
        .open_admitted(args, |book| admit_case_control(book, &capability))?;
    let date = control_date(args, &book, &capability)?;
    let done = book.close_case(capability, ordinal, date, key.as_bytes())??;
    ctx.out.at_book(&book)?;
    recorded(ctx, "case_closed", &done, "closed");
    Ok(())
}

/// Authority before any book observation for `CaseControl` mutations
/// (matching `fa_journal::case::admit`, doctrine 8).
fn admit_case_control(book: &fa::Book, capability: &fa_policy::Capability) -> Result<(), Fail> {
    fa_policy::admit_class(
        capability,
        &fa_policy::Intent {
            principal: capability.holder(),
            trunk: true,
            op: fa_policy::Op::Restate,
            book: book.context().book_id,
            legs: &[],
        },
        fa_model::EntryClass::CASE_CONTROL,
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.admit_current(capability)??;
    Ok(())
}

fn show(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let ordinal = ordinal(args, "show", "fa case show <case> --json")?;
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let book = ctx
        .books
        .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
    let Some(view) = book.case(&cap, ordinal)?? else {
        return Err(Fail::Refusal(fa_journal::refusal::Refusal::new(
            fa_journal::refusal::code::CASE_UNKNOWN,
            fa_journal::refusal::exit::REFUSAL,
            format!("this book has no restatement case {ordinal}"),
            "plan §8.3 (a RestatementCase is opened with OpenRestatementCase)",
            "list the book's cases with `fa case list --json`",
        )));
    };
    ctx.out.at_book(&book)?;
    ctx.out
        .event("case", vec![("case", case_json(&view))], &line(&view));
    Ok(())
}

/// `fa case diff <case>` (plan §15.3 Restatement): the case's as-reported vs
/// as-restated difference, by replaying the scenario diff certificate its
/// rehearsal retained, so it is the reviewed diff and not a fresh one. A
/// case not yet rehearsed has none (FA-REF-176).
fn diff(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let ordinal = ordinal(args, "diff", DIFF_EXAMPLE)?;
    if args.switch("--equity") {
        return equity::diff(ctx, args, ordinal);
    }
    let statements = args.switch("--statements");
    // The case verb's flags belong to its writing subcommands; diff takes
    // only the case number (and --statements, which --certify may certify),
    // so each other is refused rather than passed to a replay that would
    // ignore it (--grant still names the session's ops).
    if let Some(verb) = fa_verbs::registry().ok().and_then(|reg| reg.verb("case")) {
        let flag = verb
            .flags
            .iter()
            .filter(|flag| {
                flag.as_str() != "--grant"
                    && !(statements
                        && matches!(
                            flag.as_str(),
                            "--period" | "--definition" | "--render" | "--out" | "--fmd-bin"
                        ))
            })
            .find(|flag| !args.flag_all(flag.as_str()).is_empty())
            .or_else(|| {
                verb.switches
                    .iter()
                    .filter(|switch| {
                        switch.as_str() != "--statements"
                            && !(statements && switch.as_str() == "--certify")
                    })
                    .find(|switch| args.switch(switch))
            });
        if let Some(flag) = flag {
            return Err(usage(
                format!("`fa case diff` takes only the case number, not {flag}"),
                if flag == "--certify"
                    || matches!(
                        flag.as_str(),
                        "--period" | "--definition" | "--render" | "--out" | "--fmd-bin"
                    )
                {
                    STATEMENTS_EXAMPLE
                } else {
                    DIFF_EXAMPLE
                },
            ));
        }
    }
    if statements {
        return posted_statements(ctx, args, ordinal);
    }
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let view = ctx
        .books
        .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?
        .case(&cap, ordinal)??;
    let Some(view) = view else {
        return Err(Fail::Refusal(fa_journal::refusal::Refusal::new(
            fa_journal::refusal::code::CASE_UNKNOWN,
            fa_journal::refusal::exit::REFUSAL,
            format!("this book has no restatement case {ordinal}"),
            "plan §8.3 (a RestatementCase is opened with OpenRestatementCase)",
            "list the book's cases with `fa case list --json`",
        )));
    };
    let Some(rehearsal) = view.rehearsal else {
        return Err(Fail::Refusal(fa_journal::refusal::Refusal::new(
            fa_journal::refusal::code::CASE_STATE,
            fa_journal::refusal::exit::REFUSAL,
            format!(
                "restatement case {ordinal} is {} and has no rehearsal, so no diff",
                view.state.name()
            ),
            "plan §8.3 (Rehearsed: with the as-reported-vs-as-restated diff certificate attached)",
            format!("rehearse it first: {REHEARSE_EXAMPLE}"),
        )));
    };
    let mut replay = args.clone();
    replay.positional = vec![
        "replay".into(),
        format!("C:{}", hex(&rehearsal.certificate)),
    ];
    crate::notary::replay_cmd(ctx, &replay)
}

/// `fa case diff <case> --statements [--certify]` (plan §8.3, the
/// restatement diff): each affected statement's original reporting closure
/// versus the fixed Post. The shared builder preserves issued definitions and
/// labels the fallback for periods that had never been issued or locked.
/// With --certify each diff is retained and `fa replay` re-executes it.
fn posted_statements(ctx: &mut Ctx<'_>, args: &Args, ordinal: u32) -> Result<(), Fail> {
    let render_req = crate::cli::render_request(args, STATEMENTS_EXAMPLE)?;
    if args.flag_all("--period").len() > 1 || args.flag_all("--definition").len() > 1 {
        return Err(usage(
            "--period and --definition may each be supplied at most once",
            STATEMENTS_EXAMPLE,
        ));
    }
    let certify = args.switch("--certify");
    let who = ctx.principal(args);
    let cap = ctx.capability(
        args,
        if certify {
            &["read", "produce"]
        } else {
            &["read"]
        },
    )?;
    let mut book = ctx.books.open_admitted(args, |book| {
        if certify {
            fa_policy::admit_direct_write(&cap)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        crate::cli::admit_whole_book_read(
            book,
            &cap,
            if certify {
                &[fa_policy::Op::Produce]
            } else {
                &[]
            },
            "comparing a case's statements across its Post",
        )
    })?;
    let mut selected = book.case_statement_diff_requests(who, &cap, ordinal, None)??;
    if let Some(period_filter) = args.flag("--period") {
        selected.retain(|item| item.period == period_filter);
        if selected.is_empty() {
            return Err(usage(
                format!(
                    "restatement case {ordinal} has no affected statement matching --period `{period_filter}`"
                ),
                STATEMENTS_EXAMPLE,
            ));
        }
    }
    if let Some(def_filter) = args.flag("--definition") {
        let mut filtered = Vec::new();
        for item in selected {
            let meta = item
                .request
                .selection
                .statement_metadata()
                .map_err(|error| Fail::Internal(format!("case statement metadata: {error}")))?
                .ok_or_else(|| Fail::Internal("case selected a non-statement report".into()))?;
            if meta.definition_name == def_filter {
                filtered.push(item);
            }
        }
        if filtered.is_empty() {
            return Err(usage(
                format!(
                    "restatement case {ordinal} has no affected statement matching --definition `{def_filter}`"
                ),
                STATEMENTS_EXAMPLE,
            ));
        }
        selected = filtered;
    }
    if let Some(req) = render_req.as_ref()
        && req.out.is_some()
        && selected.len() != 1
    {
        return Err(usage(
            format!(
                "`fa case diff {ordinal} --statements --render` with `--out` requires selecting one statement comparison ({} matched): narrow with `--period <code>` and `--definition <layout-name>`",
                selected.len()
            ),
            STATEMENTS_EXAMPLE,
        ));
    }
    if let Some(before) = selected
        .iter()
        .map(|selected| selected.request.before)
        .min()
    {
        book.prepare_report_history(who, &cap, Some(before))??;
    }
    ctx.out.at_book(&book)?;
    for selected in selected {
        let request = &selected.request;
        let metadata = request
            .selection
            .statement_metadata()
            .map_err(|error| Fail::Internal(format!("case statement metadata: {error}")))?
            .ok_or_else(|| Fail::Internal("case selected a non-statement report".into()))?;
        let mut fields = vec![
            ("case", Json::Int(i128::from(ordinal))),
            ("period", s(&selected.period)),
            ("name", s(metadata.definition_name)),
            ("opening", Json::Bool(selected.opening)),
            ("functional", Json::Bool(selected.functional)),
            ("basis", s(selected.basis.name())),
            ("basis_period", s(&selected.basis_period)),
            ("before_known_at", Json::Int(i128::from(request.before.0))),
            (
                "after_known_at",
                Json::Int(i128::from(request.after.unwrap().0)),
            ),
        ];
        match &selected.basis {
            fa::CaseStatementBasis::FirstIssuance {
                ordinal,
                recorded_at,
                certificate,
                issued_to,
            } => {
                fields.extend([
                    ("issuance_ordinal", Json::Int(i128::from(*ordinal))),
                    ("basis_recorded_at", Json::Int(i128::from(recorded_at.0))),
                    ("issued_certificate", s(hex(certificate))),
                    ("issued_to", s(issued_to.name())),
                    ("lock_entry", Json::Null),
                ]);
            }
            fa::CaseStatementBasis::FirstLock { entry, recorded_at } => {
                fields.extend([
                    ("lock_entry", s(format!("{:032x}", entry.0))),
                    ("basis_recorded_at", Json::Int(i128::from(recorded_at.0))),
                    ("issuance_ordinal", Json::Null),
                    ("issued_certificate", Json::Null),
                    ("issued_to", Json::Null),
                ]);
            }
            fa::CaseStatementBasis::BeforePost | fa::CaseStatementBasis::BeforePostImpact => {
                fields.extend([
                    ("issuance_ordinal", Json::Null),
                    ("basis_recorded_at", Json::Null),
                    ("issued_certificate", Json::Null),
                    ("issued_to", Json::Null),
                    ("lock_entry", Json::Null),
                ]);
            }
        }
        let build_case_diff_rendering = |book: &fa::Book,
                                         files: &crate::cli::Files,
                                         capability: &fa_journal::Capability,
                                         diff: &fa::StatementDiff,
                                         req: &crate::cli::RenderRequest<'_>|
         -> Result<crate::cli::Rendering, Fail> {
            let def = match &request.selection {
                fa::ReportSelection::Statement(s) | fa::ReportSelection::FunctionalStatement(s) => {
                    fa::StatementRenderDefinition::Builtin(&s.definition)
                }
                fa::ReportSelection::CustomStatement(s) => {
                    fa::StatementRenderDefinition::Custom(&s.definition)
                }
                _ => {
                    return Err(Fail::Internal(
                        "case selected a non-statement layout".into(),
                    ));
                }
            };
            let render_units =
                crate::cli::units_at_known_at(book, fgdb_types::CommitSeq(diff.after().known_at));
            let specs = crate::cli::unit_format_specs(
                &render_units,
                diff.lines().iter().map(|line| line.unit_id),
            )?;
            let diff_ir = fa::render_restatement_diff_ir(diff.before(), diff.after(), def, &specs)
                .map_err(|e| crate::cli::statement_render_fail("restatement diff IR", e))?;
            if req.fmd_bin.is_none() && req.format == fa::StatementRenderFormat::Html {
                let tick = book
                        .corroborated_tick_at(capability, fgdb_types::CommitSeq(diff_ir.known_at))??
                        .ok_or_else(|| {
                            Fail::Environment(format!(
                                "--render html dates the document by the book's latest corroborated clock tick known at {}, and none is retained; render Markdown (--render md), which carries no date, or let fad's timed work journal TimeEvidence ticks first",
                                diff_ir.known_at
                            ))
                        })?;
                let orig_ir = fa::render_statement_ir(diff.before(), def, &specs)
                    .map_err(|e| crate::cli::statement_render_fail("original statement IR", e))?;
                let curr_ir = fa::render_statement_ir(diff.after(), def, &specs)
                    .map_err(|e| crate::cli::statement_render_fail("restated statement IR", e))?;
                let bytes = fa::render_semantic_diff_html(
                    &orig_ir,
                    &curr_ir,
                    tick.observed_utc_ns / 1_000_000_000,
                )
                .map_err(|e| crate::cli::statement_render_fail("semantic diff HTML", e))?;
                let ir_digest = diff_ir
                    .digest()
                    .map_err(|e| Fail::Internal(format!("restatement diff IR digest: {e}")))?
                    .0;
                let rendering = crate::cli::Rendering {
                    bytes,
                    tick: Some(tick),
                    pdfa_valid: false,
                    ir_digest,
                    markdown: diff_ir.markdown,
                    already_written: false,
                };
                crate::cli::write_rendering(files, req, &rendering)?;
                return Ok(rendering);
            }
            let rendering = crate::cli::render_ir(book, files, capability, req, &diff_ir)?;
            crate::cli::write_rendering(files, req, &rendering)?;
            Ok(rendering)
        };
        if certify {
            let certified = book.certify_case_statement_diff(who, &cap, &selected)??;
            let rendering = render_req
                .as_ref()
                .map(|req| {
                    build_case_diff_rendering(&book, &ctx.files, &cap, &certified.report, req)
                })
                .transpose()?;
            ctx.out.event(
                "case_statement_basis",
                fields,
                &format!(
                    "case {ordinal} {} {}: {} at {} → Post at {}",
                    selected.period,
                    metadata.definition_name,
                    selected.basis.name(),
                    request.before.0,
                    request.after.unwrap().0
                ),
            );
            crate::cli::emit_certified_statement_diff(
                &ctx.out, &ctx.files, args, &mut book, &cap, &certified,
            )?;
            if let (Some(req), Some(rendering)) = (render_req.as_ref(), rendering) {
                crate::cli::emit_rendering(&ctx.out, req, rendering);
            }
        } else {
            let diff = book.case_statement_diff(who, &cap, &selected)??;
            let rendering = render_req
                .as_ref()
                .map(|req| build_case_diff_rendering(&book, &ctx.files, &cap, &diff, req))
                .transpose()?;
            ctx.out.event(
                "case_statement_basis",
                fields,
                &format!(
                    "case {ordinal} {} {}: {} at {} → Post at {}",
                    selected.period,
                    metadata.definition_name,
                    selected.basis.name(),
                    request.before.0,
                    request.after.unwrap().0
                ),
            );
            crate::cli::render_statement_diff(&ctx.out, &book, &diff, None)?;
            if let (Some(req), Some(rendering)) = (render_req.as_ref(), rendering) {
                crate::cli::emit_rendering(&ctx.out, req, rendering);
            }
        }
    }
    Ok(())
}

fn list(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage("case list takes no argument", "fa case list --json"));
    }
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let book = ctx
        .books
        .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
    let views = book.cases(&cap)??;
    ctx.out.at_book(&book)?;
    let human = if views.is_empty() {
        "no restatement cases in this book".to_string()
    } else {
        views.iter().map(line).collect::<Vec<_>>().join("\n")
    };
    ctx.out.event(
        "cases",
        vec![("cases", Json::Arr(views.iter().map(case_json).collect()))],
        &human,
    );
    Ok(())
}
