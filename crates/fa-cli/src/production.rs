//! `fa production open|list|show|document` and `fa produce` (plan §13.2,
//! §0.4 decision 4; bead fa-6l9): litigation productions with journaled
//! Bates numbering.
//!
//! A matter's profile fixes its Bates prefix and first number once. `fa
//! produce` journals the next numbers for each document the matter has not
//! produced (a produced document keeps its range), then writes the volume
//! into a new directory: the Concordance DAT and Opticon OPT load files and
//! each fully readable document's native. A document the capability reads
//! only through its redacted view is listed as redacted and ships no bytes.

use fa::production::{LoadFileFormat, bates_assignments_from_view};
use fa_journal::refusal::{Refusal, code, exit};
use fa_journal::{
    ProducedDocument, ProductionProfile, ProductionView, RecordedExhibit, RecordedRange,
};
use fa_model::Oid;

use crate::args::Args;
use crate::cli::{Ctx, Fail, control_date, hex, usage, write_new_output_file};
use crate::json::{Json, obj, s};

const OPEN_EXAMPLE: &str = "fa production open <matter> --bates-prefix <PREFIX> [--start <n>] [--load-file dat] [--protective-order <oid>] --json";
const EXHIBIT_EXAMPLE: &str = "fa exhibit mark <document> --label <label> --matter <matter> --json";
const PRODUCE_EXAMPLE: &str = "fa produce --matter <matter> --document <oid>[:pages[:designation]]... --out <new-dir> [--withhold <oid>]... [--privilege <claims.json>] [--volume VOL001] --json";
const BUNDLE_PRODUCE_EXAMPLE: &str = "fa produce --matter <matter> --bundle [--state <oid>|latest] [--account <code> --from YYYY-MM-DD --to YYYY-MM-DD | --entry <vid>...] [--balance <code>:<UNIT>[:YYYY-MM-DD]]... [--inline-documents] [--with-recording-facts] [--counsel <name> --reviewed-on YYYY-MM-DD] --out <new-dir> --json";
const PRIVILEGE_EXAMPLE: &str = "--privilege claims.json: [{\"document\": \"<oid>\", \"date\": \"YYYY-MM-DD\", \"author\": \"...\", \"recipients\": [\"...\"], \"description\": \"...\", \"basis\": \"Attorney-client privilege\"}]";
/// The designation names `--document` accepts, by tag (Appendix A).
const DESIGNATIONS: [&str; 4] = ["none", "confidential", "aeo", "highly-confidential"];

pub(crate) fn production_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(1).map(String::as_str) {
        Some("open") => open(ctx, args),
        Some("list") => list(ctx, args),
        Some("show") => show(ctx, args),
        Some("document") => document(ctx, args),
        _ => Err(usage(
            "production has the subcommands open, list, show and document",
            OPEN_EXAMPLE,
        )),
    }
}

fn one_positional<'a>(args: &'a Args, sub: &str, what: &str) -> Result<&'a str, Fail> {
    match args.positional.get(2) {
        Some(value) if args.positional.len() == 3 => Ok(value.as_str()),
        _ => Err(usage(
            format!("production {sub} takes exactly one {what}"),
            format!("fa production {sub} <{what}> --json"),
        )),
    }
}

fn one_flag<'a>(args: &'a Args, flag: &str, example: &str) -> Result<Option<&'a str>, Fail> {
    if args.flag_all(flag).len() > 1 {
        return Err(usage(format!("{flag} is given once"), example));
    }
    Ok(args.flag(flag))
}

fn unknown(matter: &str) -> Fail {
    Refusal::new(
        code::PRODUCTION_UNKNOWN,
        exit::REFUSAL,
        format!("this book has no production profile for matter `{matter}`"),
        "plan §13.2 (a ProductionProfile governs a matter's productions)",
        "list the book's matters with `fa production list --json`, or open one with `fa production open <matter> --bates-prefix <PREFIX>`",
    )
    .into()
}

fn vid_hex(v: fgdb_types::VId) -> Json {
    s(format!("{:032x}", v.0))
}

fn seq(v: fgdb_types::CommitSeq) -> Json {
    Json::Int(i128::from(v.0))
}

fn load_file_name(tag: u8) -> &'static str {
    match LoadFileFormat::from_tag(tag) {
        Some(LoadFileFormat::ConcordanceDatOpt) => "dat",
        Some(LoadFileFormat::EdrmXml) => "edrm",
        Some(LoadFileFormat::Both) => "both",
        None => "unregistered",
    }
}

fn designation_name(tag: u8) -> &'static str {
    DESIGNATIONS
        .get(usize::from(tag))
        .copied()
        .unwrap_or("unregistered")
}

/// One matter's profile as robot data.
fn summary_json(view: &ProductionView) -> Json {
    let p = &view.profile;
    obj(vec![
        ("matter", s(&p.matter)),
        ("profile", vid_hex(view.vid)),
        ("bates_prefix", s(&p.bates_prefix)),
        ("first_bates", Json::Int(i128::from(p.first_bates))),
        ("next_bates", Json::Int(i128::from(view.next_bates))),
        ("load_file", s(load_file_name(p.load_file_format))),
        (
            "protective_order",
            p.protective_order.map_or(Json::Null, |o| s(hex(&o.0))),
        ),
        ("state", s(view.state.name())),
        ("opened_at", seq(view.opened_at)),
        ("opened_by", vid_hex(view.opened_by)),
        ("documents", Json::Int(view.ranges.len() as i128)),
    ])
}

/// One assigned range as robot data; `with_matter` leads with the matter,
/// for a document's ranges across matters.
pub(crate) fn range_json(
    profile: &ProductionProfile,
    r: &RecordedRange,
    with_matter: bool,
) -> Json {
    let mut fields = Vec::with_capacity(10);
    if with_matter {
        fields.push(("matter", s(&profile.matter)));
    }
    fields.extend([
        ("document", s(hex(&r.range.document.0))),
        ("doc_commit", s(hex(&r.range.doc_commit))),
        ("beg_bates", s(profile.label(r.range.start))),
        ("end_bates", s(profile.label(r.range.end))),
        ("pages", Json::Int(i128::from(r.range.pages()))),
        ("designation", s(designation_name(r.range.designation))),
        ("record", vid_hex(r.record)),
        ("recorded_at", seq(r.recorded_at)),
        ("produced_by", vid_hex(r.produced_by)),
    ]);
    obj(fields)
}

fn exhibit_json(e: &RecordedExhibit) -> Json {
    obj(vec![
        ("attestation", vid_hex(e.attestation)),
        ("document", s(hex(&e.document.0))),
        ("label", s(&e.label)),
        ("signed_digest", s(hex(&e.signed_digest))),
        ("recorded_at", seq(e.recorded_at)),
        ("attested_by", vid_hex(e.attested_by)),
    ])
}

pub(crate) fn exhibit_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(1).map(String::as_str) {
        Some("mark") => mark_exhibit(ctx, args),
        _ => Err(usage("exhibit has the subcommand mark", EXHIBIT_EXAMPLE)),
    }
}

fn mark_exhibit(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let doc_text = match args.positional.get(2) {
        Some(value) if args.positional.len() == 3 => value.as_str(),
        _ => {
            return Err(usage(
                "exhibit mark takes exactly one document oid",
                EXHIBIT_EXAMPLE,
            ));
        }
    };
    let document = Oid(crate::document::hex32(
        doc_text.strip_prefix("D:").unwrap_or(doc_text),
        "the document oid",
    )?);
    let label = args.require("--label", "the exhibit label, for example Px-12")?;
    if args.flag_all("--label").len() > 1 {
        return Err(usage("--label is given once", EXHIBIT_EXAMPLE));
    }
    let matter = args.require("--matter", "the matter whose profile marks this exhibit")?;
    if args.flag_all("--matter").len() > 1 {
        return Err(usage("--matter is given once", EXHIBIT_EXAMPLE));
    }
    let routed = ctx.routed_through_daemon();
    let capability = ctx.capability(args, &["produce"])?;
    let mut key = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_class(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::Produce,
                book: book.context().book_id,
                legs: &[],
            },
            fa_model::EntryClass::PRODUCTION_CONTROL,
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        key = crate::principal::load_principal_key_from_files(
            &ctx.files,
            routed,
            args,
            "--sign-key",
        )?;
        Ok(())
    })?;
    crate::principal::sign_with(&mut book, key);
    let marked = book.mark_exhibit(capability, matter, document, label)??;
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "exhibit_marked",
        vec![
            ("attestation", vid_hex(marked.attestation)),
            ("matter", s(&marked.matter)),
            ("document", s(hex(&marked.document.0))),
            ("label", s(&marked.label)),
            ("signed_digest", s(hex(&marked.signed_digest))),
            ("recorded_at", seq(marked.recorded_at)),
            ("already_recorded", Json::Bool(marked.already_recorded)),
        ],
        &format!(
            "matter {}: exhibit {} -> {} ({}attestation {:032x}, record {})",
            marked.matter,
            marked.label,
            hex(&marked.document.0),
            if marked.already_recorded {
                "was already marked; "
            } else {
                ""
            },
            marked.attestation.0,
            marked.recorded_at.0
        ),
    );
    Ok(())
}

fn open(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let matter = one_positional(args, "open", "matter")?.to_string();
    let prefix = args.require(
        "--bates-prefix",
        "the matter's Bates prefix, for example ACME-SEC",
    )?;
    if args.flag_all("--bates-prefix").len() > 1 {
        return Err(usage("--bates-prefix is given once", OPEN_EXAMPLE));
    }
    let first_bates = match one_flag(args, "--start", OPEN_EXAMPLE)? {
        None => 1,
        Some(text) => text.parse::<u64>().map_err(|_| {
            usage(
                format!("--start `{text}` is not a Bates number"),
                "--start <n>   (the matter's first Bates number, 1 by default)",
            )
        })?,
    };
    let load_file_format = match one_flag(args, "--load-file", OPEN_EXAMPLE)? {
        None | Some("dat") => LoadFileFormat::ConcordanceDatOpt.tag(),
        // EDRM XML binds the bundle digest: such a matter produces through
        // `fa produce --bundle`.
        Some("edrm") => LoadFileFormat::EdrmXml.tag(),
        Some("both") => LoadFileFormat::Both.tag(),
        Some(other) => {
            return Err(usage(
                format!("--load-file `{other}` is not a load-file format"),
                "--load-file dat|edrm|both",
            ));
        }
    };
    let protective_order = one_flag(args, "--protective-order", OPEN_EXAMPLE)?
        .map(|text| crate::document::hex32(text, "--protective-order").map(Oid))
        .transpose()?;
    let key = one_flag(args, "--key", OPEN_EXAMPLE)?
        .unwrap_or("open")
        .to_string();
    let capability = ctx.capability(args, &["produce"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_class(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::Produce,
                book: book.context().book_id,
                legs: &[],
            },
            fa_model::EntryClass::PRODUCTION_CONTROL,
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        Ok(())
    })?;
    let date = control_date(args, &book, &capability)?;
    let profile = ProductionProfile {
        book_id: book.context().book_id,
        matter: matter.clone(),
        bates_prefix: prefix.to_string(),
        first_bates,
        load_file_format,
        protective_order,
    };
    let opened = book.open_production(capability.clone(), profile, date, key.as_bytes())??;
    let view = book
        .production(&capability, &matter)??
        .ok_or_else(|| unknown(&matter))?;
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "production_opened",
        vec![
            ("production", summary_json(&view)),
            ("control_entry", vid_hex(opened.control_entry)),
            ("recorded_at", seq(opened.recorded_at)),
            ("already_recorded", Json::Bool(opened.already_recorded)),
        ],
        &format!(
            "matter {matter}: production profile {} (Bates {}..., record {})",
            if opened.already_recorded {
                "was already open"
            } else {
                "opened"
            },
            view.profile.label(view.profile.first_bates),
            opened.recorded_at.0
        ),
    );
    Ok(())
}

fn list(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "production list takes no argument",
            "fa production list --json",
        ));
    }
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let book = ctx
        .books
        .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
    let views = book.productions(&cap)??;
    ctx.out.at_book(&book)?;
    let human = if views.is_empty() {
        "no production profiles in this book".to_string()
    } else {
        views
            .iter()
            .map(|v| {
                format!(
                    "{} prefix={} next={} {} document(s)",
                    v.profile.matter,
                    v.profile.bates_prefix,
                    v.profile.label(v.next_bates),
                    v.ranges.len()
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    ctx.out.event(
        "productions",
        vec![(
            "productions",
            Json::Arr(views.iter().map(summary_json).collect()),
        )],
        &human,
    );
    Ok(())
}

fn show(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let matter = one_positional(args, "show", "matter")?.to_string();
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let book = ctx
        .books
        .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
    let view = book
        .production(&cap, &matter)??
        .ok_or_else(|| unknown(&matter))?;
    ctx.out.at_book(&book)?;
    let mut human = vec![format!(
        "matter {matter}: Bates prefix {}, next {}, {} document(s)",
        view.profile.bates_prefix,
        view.profile.label(view.next_bates),
        view.ranges.len()
    )];
    let assignments = bates_assignments_from_view(&view)
        .map_err(|e| Fail::Internal(format!("Bates assignment projection: {e}")))?;
    for (r, assignment) in view.ranges.iter().zip(&assignments) {
        human.push(format!(
            "  {} {} ({} pages, {})",
            assignment.range_label(),
            hex(&r.range.document.0),
            assignment.page_count,
            designation_name(r.range.designation)
        ));
    }
    for e in &view.exhibits {
        human.push(format!("  exhibit {}: {}", e.label, hex(&e.document.0)));
    }
    ctx.out.event(
        "production_detail",
        vec![
            ("production", summary_json(&view)),
            (
                "ranges",
                Json::Arr(
                    view.ranges
                        .iter()
                        .map(|r| range_json(&view.profile, r, false))
                        .collect(),
                ),
            ),
            (
                "exhibits",
                Json::Arr(view.exhibits.iter().map(exhibit_json).collect()),
            ),
        ],
        &human.join("\n"),
    );
    Ok(())
}

fn document(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let text = one_positional(args, "document", "oid")?;
    let oid = Oid(crate::document::hex32(text, "the document oid")?);
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let book = ctx
        .books
        .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
    let ranges = book.document_bates_ranges(&cap, &oid)??;
    ctx.out.at_book(&book)?;
    let human = if ranges.is_empty() {
        format!(
            "document {} has not been produced in any matter",
            hex(&oid.0)
        )
    } else {
        ranges
            .iter()
            .map(|(p, r)| {
                format!(
                    "{}: {}..={}",
                    p.matter,
                    p.label(r.range.start),
                    p.label(r.range.end)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let rows = ranges.iter().map(|(p, r)| range_json(p, r, true)).collect();
    ctx.out.event(
        "document_bates_ranges",
        vec![("document", s(hex(&oid.0))), ("ranges", Json::Arr(rows))],
        &human,
    );
    Ok(())
}

/// `<oid>[:pages[:designation]]`: pages may be empty (`<oid>::aeo`).
fn parse_document(text: &str) -> Result<ProducedDocument, Fail> {
    let mut parts = text.split(':');
    let oid = parts.next().unwrap_or_default();
    let document = Oid(crate::document::hex32(oid, "--document")?);
    let pages = match parts.next() {
        None | Some("") => None,
        Some(p) => Some(p.parse::<u64>().map_err(|_| {
            usage(
                format!("--document {text}: `{p}` is not a page count"),
                PRODUCE_EXAMPLE,
            )
        })?),
    };
    let designation = match parts.next() {
        None | Some("") => None,
        Some(d) => {
            let tag = DESIGNATIONS.iter().position(|n| *n == d).ok_or_else(|| {
                usage(
                    format!(
                        "--document {text}: `{d}` is not a designation ({})",
                        DESIGNATIONS.join(", ")
                    ),
                    PRODUCE_EXAMPLE,
                )
            })?;
            Some(u8::try_from(tag).unwrap_or(u8::MAX))
        }
    };
    if parts.next().is_some() {
        return Err(usage(
            format!("--document {text} has more than oid, pages and designation"),
            PRODUCE_EXAMPLE,
        ));
    }
    Ok(ProducedDocument {
        document,
        pages,
        designation,
    })
}

/// `--withhold <oid>` (repeatable) and `--privilege <file.json>`: the
/// documents withheld in full and each claim's metadata.
fn parse_claims(files: &crate::cli::Files, args: &Args) -> Result<fa::PrivilegeClaims, Fail> {
    let mut claims = fa::PrivilegeClaims::default();
    for text in args.flag_all("--withhold") {
        claims
            .withheld
            .push(Oid(crate::document::hex32(text, "--withhold")?));
    }
    let Some(path) = one_flag(args, "--privilege", PRODUCE_EXAMPLE)? else {
        return Ok(claims);
    };
    let text = files.read_text(path)?;
    let doc = crate::cli::parse_json(path, &text)?;
    let bad = |what: String| usage(format!("--privilege {path}: {what}"), PRIVILEGE_EXAMPLE);
    let Json::Arr(rows) = doc else {
        return Err(bad("expected a JSON array of claims".into()));
    };
    for (i, row) in rows.iter().enumerate() {
        let Json::Obj(fields) = row else {
            return Err(bad(format!("claim {i} is not an object")));
        };
        if let Some((key, _)) = fields.iter().find(|(k, _)| {
            !matches!(
                k.as_str(),
                "document" | "date" | "author" | "recipients" | "description" | "basis"
            )
        }) {
            return Err(bad(format!("claim {i} has an unknown field `{key}`")));
        }
        let text_field = |key: &str| -> Result<&str, Fail> {
            row.get(key)
                .and_then(Json::as_str)
                .ok_or_else(|| bad(format!("claim {i} needs a string `{key}`")))
        };
        let document = Oid(crate::document::hex32(
            text_field("document")?,
            "--privilege document",
        )?);
        let date = fa_time::DateDay::parse(text_field("date")?)
            .map_err(|e| bad(format!("claim {i}: date: {e}")))?;
        let recipients = match row.get("recipients") {
            None | Some(Json::Null) => Vec::new(),
            Some(Json::Arr(items)) => items
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| bad(format!("claim {i}: each recipient is a string")))
                })
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => return Err(bad(format!("claim {i}: recipients is an array of strings"))),
        };
        let entry = fa::PrivilegeEntry {
            date,
            author: text_field("author")?.to_string(),
            recipients,
            description: text_field("description")?.to_string(),
            basis: text_field("basis")?.to_string(),
        };
        if claims.metadata.insert(document, entry).is_some() {
            return Err(bad(format!(
                "claim {i} names document {} a second time",
                hex(&document.0)
            )));
        }
    }
    Ok(claims)
}

/// `--counsel <name> --reviewed-on <day>`: counsel's review of the FRE
/// 902(11) certification's wording. Without it the certification says that
/// counsel has not reviewed it.
fn parse_counsel_review(args: &Args) -> Result<Option<fa::CounselReview>, Fail> {
    let (reviewer, day) = match (
        one_flag(args, "--counsel", BUNDLE_PRODUCE_EXAMPLE)?,
        one_flag(args, "--reviewed-on", BUNDLE_PRODUCE_EXAMPLE)?,
    ) {
        (None, None) => return Ok(None),
        (Some(reviewer), Some(day)) => (reviewer.trim(), day),
        _ => {
            return Err(usage(
                "--counsel and --reviewed-on name one review: give both or neither",
                BUNDLE_PRODUCE_EXAMPLE,
            ));
        }
    };
    if reviewer.is_empty()
        || reviewer.chars().count() > 128
        || reviewer.chars().any(char::is_control)
    {
        return Err(usage(
            "--counsel is the reviewer's name, 1 to 128 characters on one line",
            BUNDLE_PRODUCE_EXAMPLE,
        ));
    }
    let reviewed_on = fa_time::DateDay::parse(day)
        .map_err(|e| usage(format!("--reviewed-on: {e}"), BUNDLE_PRODUCE_EXAMPLE))?;
    Ok(Some(fa::CounselReview {
        reviewer: reviewer.to_string(),
        reviewed_on,
    }))
}

fn needs_bundle(flag: &str) -> Fail {
    usage(
        format!("{flag} is about a bundle: add --bundle"),
        BUNDLE_PRODUCE_EXAMPLE,
    )
}

/// `fa produce`: journal the Bates numbers, then write the volume into a
/// new directory. The directory is refused before anything is journaled.
/// With `--document`, the default key is the request itself; with
/// `--bundle`, it is the bundle's digest (its scope against its
/// checkpoint). Either way the identical command after a failed write
/// returns the recorded production.
pub(crate) fn produce_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 1 {
        return Err(usage(
            "produce takes no positional argument",
            PRODUCE_EXAMPLE,
        ));
    }
    let matter = args.require(
        "--matter",
        "the matter whose profile numbers this production",
    )?;
    if args.flag_all("--matter").len() > 1 {
        return Err(usage("--matter is given once", PRODUCE_EXAMPLE));
    }
    let named = args.flag_all("--document");
    let bundled = args.switch("--bundle");
    let scope = if bundled {
        if !named.is_empty() {
            return Err(usage(
                "a production names its documents with --document or through --bundle, not both",
                BUNDLE_PRODUCE_EXAMPLE,
            ));
        }
        Some(crate::proof::bundle_scope_args(
            args,
            BUNDLE_PRODUCE_EXAMPLE,
        )?)
    } else {
        for flag in [
            "--state",
            "--account",
            "--from",
            "--to",
            "--entry",
            "--balance",
            "--counsel",
            "--reviewed-on",
        ] {
            if args.flag(flag).is_some() {
                return Err(needs_bundle(flag));
            }
        }
        for switch in ["--inline-documents", "--with-recording-facts"] {
            if args.switch(switch) {
                return Err(needs_bundle(switch));
            }
        }
        if named.is_empty() {
            return Err(usage(
                "produce needs at least one --document, or --bundle",
                PRODUCE_EXAMPLE,
            ));
        }
        None
    };
    let documents = named
        .iter()
        .map(|d| parse_document(d))
        .collect::<Result<Vec<_>, _>>()?;
    let out = args.require("--out", "a new directory for the production volume")?;
    if out.is_empty() || out == "-" || args.flag_all("--out").len() > 1 {
        return Err(usage(
            "--out names one new directory; - is not a directory",
            PRODUCE_EXAMPLE,
        ));
    }
    let volume = one_flag(args, "--volume", PRODUCE_EXAMPLE)?
        .unwrap_or(fa::DEFAULT_PRODUCTION_VOLUME)
        .to_string();
    let explicit_key = one_flag(args, "--key", PRODUCE_EXAMPLE)?.map(str::to_string);
    let counsel_review = parse_counsel_review(args)?;
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "produce"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_read(&capability, principal, book.context().book_id)
            .and_then(|()| fa_policy::require(&capability, fa_policy::Op::Produce, "produce"))
            .and_then(|()| fa_policy::admit_direct_write(&capability))
            .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        Ok(())
    })?;
    let claims = parse_claims(&ctx.files, args)?;
    let target = ctx.files.resolve(out);
    if target.exists() {
        return Err(usage(
            format!("{out} already exists; a production volume is written into a new directory"),
            "choose a new --out directory; an existing path is never reused",
        ));
    }
    let date = control_date(args, &book, &capability)?;
    // Every document's read and every claim are judged before the numbers
    // are journaled.
    let (produced, volume) = match &scope {
        None => {
            let key = explicit_key.unwrap_or_else(|| {
                let parts: Vec<&[u8]> = std::iter::once(matter.as_bytes())
                    .chain(named.iter().map(|d| d.as_bytes()))
                    .collect();
                format!(
                    "produce:{}",
                    hex(&fa_model::domain_digest(b"fa:cli-produce-key:v1", &parts))
                )
            });
            book.produce_volume(
                &capability,
                matter,
                documents,
                &claims,
                &volume,
                date,
                key.as_bytes(),
            )??
        }
        Some(scope) => {
            let request = crate::proof::bundle_request(
                scope,
                args,
                &mut book,
                &capability,
                BUNDLE_PRODUCE_EXAMPLE,
            )?;
            book.produce_bundle_volume(
                principal,
                &capability,
                matter,
                scope.state,
                &request,
                &claims,
                &volume,
                args.switch("--with-recording-facts"),
                counsel_review,
                date,
                explicit_key.as_deref().map(str::as_bytes),
            )??
            .ok_or_else(|| {
                Fail::from(Refusal::new(
                    fa::proof::code::PROOF_STATE_UNKNOWN,
                    exit::USAGE,
                    match scope.state {
                        Some(oid) => format!(
                            "accumulator state {} is not on this book's recorded checkpoint chain",
                            hex(&oid.0)
                        ),
                        None => "the book has no recorded accumulator checkpoint to produce against"
                            .into(),
                    },
                    "plan §13.2 (a bundle is produced against a journaled AccumulatorState)",
                    "use fa verify accumulator --json to find a recorded state; the owner can publish one with fa checkpoint create --grant witness",
                ))
            })?
        }
    };
    write_volume(
        &ctx.out, &ctx.files, &book, out, &target, &produced, &volume,
    )
}

/// The unsigned FRE 902(11) certification in the volume of a bundle that
/// carries the records behind it.
const CERTIFICATION_FILE: &str = "FRE902_11_CERTIFICATION.md";

/// What the certification counted, and who reviewed its wording.
fn certification_json(certification: &fa::Fre90211Certification) -> Json {
    let c = &certification.counts;
    let n = |count: u64| Json::Int(i128::from(count));
    let review = certification.counsel_review.as_ref();
    obj(vec![
        ("file", s(CERTIFICATION_FILE)),
        ("counsel", review.map_or(Json::Null, |r| s(&r.reviewer))),
        (
            "reviewed_on",
            review.map_or(Json::Null, |r| s(r.reviewed_on.render())),
        ),
        ("entries", n(c.total_entries)),
        ("withheld", n(c.privileged_withheld_entries)),
        ("before_effective_date", n(c.delay_before_effective_date)),
        ("within_1_day", n(c.delay_within_1_day)),
        ("within_7_days", n(c.delay_2_to_7_days)),
        ("within_30_days", n(c.delay_8_to_30_days)),
        ("late", n(c.weak_late_entries)),
        ("no_clock_evidence", n(c.no_clock_evidence)),
        ("unknown_principal", n(c.principal_unknown_kind)),
        ("agent_made", n(c.weak_agent_made_entries)),
        ("asserted", n(c.weak_manual_assertion_entries)),
        ("migrated", n(c.weak_migrated_entries)),
    ])
}

/// Write the volume's files into the new directory `target` and emit
/// `production_recorded`.
fn write_volume(
    sink: &crate::cli::Out,
    host: &crate::cli::Files,
    book: &fa::Book,
    out: &str,
    target: &std::path::Path,
    produced: &fa_journal::Produced,
    volume: &fa::ProductionVolume,
) -> Result<(), Fail> {
    std::fs::create_dir(target).map_err(|e| {
        usage(
            format!("cannot create the production directory {out}: {e}"),
            "choose a new --out directory; the Bates numbers stay journaled, and the identical command returns this production",
        )
    })?;
    let name = &volume.volume;
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    if let (Some(dat), Some(opt)) = (&volume.dat, &volume.opt) {
        files.push((format!("{name}.dat"), dat.clone().into_bytes()));
        files.push((format!("{name}.opt"), opt.clone().into_bytes()));
    }
    if let Some(edrm) = &volume.edrm {
        files.push((format!("{name}.xml"), edrm.clone().into_bytes()));
    }
    files.push((
        "PRIVILEGE_LOG.md".to_string(),
        volume.privilege_log.to_markdown().into_bytes(),
    ));
    if let Some(delivery) = &volume.bundle {
        files.push((format!("{name}.fab"), delivery.bundle.bundle.bytes.clone()));
        files.push((format!("{name}.receipt"), delivery.bundle.receipt.clone()));
        let fre902 = &delivery.fre902;
        files.push((
            "FRE902_DECLARATION.md".to_string(),
            fre902.declaration_template_md.clone().into_bytes(),
        ));
        files.push((
            "FRE902_VERIFICATION.md".to_string(),
            fre902.verification_procedure_md.clone().into_bytes(),
        ));
        files.push((
            "FRE902_NOTICE.md".to_string(),
            fre902.adverse_party_notice_template_md.clone().into_bytes(),
        ));
        if let Some(certification) = &delivery.bundle.certification {
            files.push((
                CERTIFICATION_FILE.to_string(),
                certification.template_md.clone().into_bytes(),
            ));
        }
    }
    if !volume.natives.is_empty() {
        std::fs::create_dir(target.join("NATIVES")).map_err(|e| {
            Fail::Environment(format!(
                "could not create {out}/NATIVES: {e}; the Bates numbers stay journaled, so rerun the identical command with a new --out"
            ))
        })?;
        files.extend(volume.natives.iter().cloned());
    }
    let mut written = Vec::with_capacity(files.len());
    for (file, bytes) in &files {
        let path = format!("{out}/{file}");
        write_new_output_file(host, &path, bytes, "production", "--out")?;
        written.push(obj(vec![
            ("name", s(file)),
            ("bytes", Json::Int(bytes.len() as i128)),
            (
                "digest",
                s(hex(&fa_model::domain_digest(
                    b"fa:production-file:v1",
                    &[bytes],
                ))),
            ),
        ]));
    }
    sink.at_book(book)?;
    let profile = &produced.profile;
    let ranges: Vec<Json> = produced
        .ranges
        .iter()
        .zip(&volume.records)
        .map(|(r, record)| {
            obj(vec![
                ("document", s(hex(&r.range.document.0))),
                ("beg_bates", s(profile.label(r.range.start))),
                ("end_bates", s(profile.label(r.range.end))),
                ("pages", Json::Int(i128::from(r.range.pages()))),
                ("designation", s(designation_name(r.range.designation))),
                ("assigned", Json::Bool(r.assigned)),
                ("redacted", Json::Bool(record.redacted)),
                (
                    "native",
                    if record.native_path.is_empty() {
                        Json::Null
                    } else {
                        s(&record.native_path)
                    },
                ),
            ])
        })
        .collect();
    let privilege_log: Vec<Json> = volume
        .privilege_log
        .rows
        .iter()
        .map(|row| {
            obj(vec![
                ("document", s(hex(&row.document_oid.0))),
                ("doc_commit", s(hex(&row.doc_commit))),
                ("bates", row.bates_range.as_deref().map_or(Json::Null, s)),
                ("date", row.date.map_or(Json::Null, |d| s(d.render()))),
                ("author", s(&row.author)),
                (
                    "recipients",
                    Json::Arr(row.recipients.iter().map(s).collect()),
                ),
                ("description", s(&row.description)),
                ("basis", s(&row.basis)),
                ("treatment", s(row.treatment.label())),
            ])
        })
        .collect();
    let bundle = volume.bundle.as_ref().map_or(Json::Null, |delivery| {
        let key = hex(&delivery.checkpoint_public_key);
        let certification = delivery.bundle.certification.as_ref();
        let written = |file: &str| crate::cli::quoted_argument(&format!("{out}/{file}"));
        let mut verify = format!(
            "fa-verify bundle {} --key {key} --receipt {}",
            written(&format!("{name}.fab")),
            written(&format!("{name}.receipt"))
        );
        if certification.is_some() {
            verify.push_str(&format!(" --certification {}", written(CERTIFICATION_FILE)));
        }
        obj(vec![
            ("digest", s(hex(&delivery.bundle.bundle.digest))),
            ("checkpoint", s(hex(&delivery.bundle.checkpoint.oid.0))),
            ("checkpoint_public_key", s(&key)),
            ("verify", s(verify)),
            (
                "certification",
                certification.map_or(Json::Null, certification_json),
            ),
        ])
    });
    let assigned = produced.ranges.iter().filter(|r| r.assigned).count();
    let (record, recorded_at) = produced
        .record
        .map_or((Json::Null, Json::Null), |(v, at)| (vid_hex(v), seq(at)));
    sink.event(
        "production_recorded",
        vec![
            ("matter", s(&profile.matter)),
            ("record", record),
            ("recorded_at", recorded_at),
            ("already_recorded", Json::Bool(produced.already_recorded)),
            ("next_bates", s(profile.label(produced.next_bates))),
            ("volume", s(name)),
            ("out", s(out)),
            ("ranges", Json::Arr(ranges)),
            ("privilege_log", Json::Arr(privilege_log)),
            ("bundle", bundle),
            ("files", Json::Arr(written)),
        ],
        &format!(
            "matter {}: {} document(s) in {out} ({assigned} newly numbered, next {}){}",
            profile.matter,
            produced.ranges.len(),
            profile.label(produced.next_bates),
            if volume.bundle.is_some() {
                "; the bundle and its receipt verify offline with fa-verify bundle"
            } else {
                ""
            }
        ),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_arguments_name_pages_and_designations_or_refuse() {
        let oid = "ab".repeat(32);
        let parsed = |text: &str| parse_document(text).ok().map(|d| (d.pages, d.designation));
        assert_eq!(parsed(&oid), Some((None, None)));
        assert_eq!(parsed(&format!("{oid}:12:aeo")), Some((Some(12), Some(2))));
        assert_eq!(
            parsed(&format!("{oid}::confidential")),
            Some((None, Some(1)))
        );
        for bad in [
            format!("{oid}:x"),
            format!("{oid}:1:secret"),
            format!("{oid}:1:aeo:extra"),
            "abc".to_string(),
        ] {
            assert!(parse_document(&bad).is_err(), "{bad}");
        }
        assert_eq!(designation_name(3), "highly-confidential");
        assert_eq!(load_file_name(1), "dat");
    }
}
