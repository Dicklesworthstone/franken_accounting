//! Host orchestration for independently pinned native member books.
//!
//! The retained native folds are loaded under each book's ordinary lease and
//! current read authority. The shared facade owns accounting and mapping law;
//! this module accepts no caller-provided balances or attestations.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use fa::consolidation::native_multi_book::NativeConsolidationMember;
use fa::{Book, BookKeys, Entropy};
use fa_journal::{Refusal, exit};
use fa_model::Id128;
use fa_policy::Capability;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::cli::{Ctx, Fail, Files, admit_whole_book_read, known_at_flag, parse_json, usage};
use crate::json::Json;
use crate::lease::{Lease, LeaseError};

const HELP: &str = "fa consolidate --period FY2026-P03 --input members.json [--as-known-at <group-seq>] [--functional] --book <group-dir> --json; each member names entity, book, period, positive known_at, positive mapping_version and accounts mapping local codes to group codes; book paths resolve against the command working directory";
const MAX_MEMBERS: usize = 1024;

struct MemberSpec {
    entity: String,
    directory: String,
    period: String,
    known_at: CommitSeq,
    mapping_version: u64,
    accounts: Vec<(String, String)>,
    expected_book: Option<Id128>,
}

fn host_only() -> Fail {
    Refusal::new(
        fa_journal::refusal::code::CAPABILITY,
        exit::SAFETY,
        "native multi-book consolidation opens member directories only in the unbound host CLI",
        "plan §14.2 (a bound book or daemon request cannot acquire authority over arbitrary host books)",
        "run fa consolidate --input members.json --book <group-dir> directly on the host without a token or daemon",
    )
    .into()
}

fn options(args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 1
        || args.flag_all("--input").len() != 1
        || args.flag_all("--period").len() != 1
    {
        return Err(usage(
            "multi-book consolidation requires one --input and one --period",
            HELP,
        ));
    }
    if args.switch("--certify") || args.flag("--certificate-out").is_some() {
        return Err(usage(
            "native multi-book results are reproducible reads; portable certification is not available",
            HELP,
        ));
    }
    if args
        .flag("--branch")
        .is_some_and(|branch| branch != "trunk")
    {
        return Err(usage(
            "native member books and the consolidation book must select trunk",
            HELP,
        ));
    }
    for (flag, values) in &args.flags {
        if ![
            "--input",
            "--period",
            "--as-known-at",
            "--known-at",
            "--branch",
            "--book",
            "--keys",
            "--as",
            "--grant",
            "--via",
            "--format",
        ]
        .contains(&flag.as_str())
        {
            return Err(usage(
                format!("{flag} is not used by native multi-book consolidation"),
                HELP,
            ));
        }
        if flag != "--grant" && values.len() != 1 {
            return Err(usage(format!("{flag} may be supplied only once"), HELP));
        }
    }
    for switch in &args.switches {
        if !["--json", "--functional", "--no-color"].contains(&switch.as_str()) {
            return Err(usage(
                format!("{switch} is not used by native multi-book consolidation"),
                HELP,
            ));
        }
    }
    Ok(())
}

fn fields<'a>(value: &'a Json, allowed: &[&str], what: &str) -> Result<&'a [(String, Json)], Fail> {
    let Json::Obj(fields) = value else {
        return Err(usage(format!("{what} must be a JSON object"), HELP));
    };
    let mut seen = BTreeSet::new();
    for (key, _) in fields {
        if !allowed.contains(&key.as_str()) || !seen.insert(key.as_str()) {
            return Err(usage(
                format!("{what} contains an unknown or duplicate field {key}"),
                HELP,
            ));
        }
    }
    Ok(fields)
}

fn text<'a>(value: &'a Json, field: &str) -> Result<&'a str, Fail> {
    value
        .get(field)
        .and_then(Json::as_str)
        .filter(|value| !value.trim().is_empty() && !value.contains('\0'))
        .ok_or_else(|| usage(format!("member {field} must be a nonempty string"), HELP))
}

fn positive_u64(value: &Json, field: &str) -> Result<u64, Fail> {
    let Some(Json::Int(number)) = value.get(field) else {
        return Err(usage(
            format!("member {field} must be an explicit positive integer"),
            HELP,
        ));
    };
    u64::try_from(*number)
        .ok()
        .filter(|number| *number > 0)
        .ok_or_else(|| {
            usage(
                format!("member {field} must be a positive integer fitting u64"),
                HELP,
            )
        })
}

fn parse(value: &Json) -> Result<Vec<MemberSpec>, Fail> {
    fields(value, &["members"], "multi-book input")?;
    let Some(Json::Arr(members)) = value.get("members") else {
        return Err(usage("multi-book input requires a members array", HELP));
    };
    if !(2..=MAX_MEMBERS).contains(&members.len()) {
        return Err(usage(
            "multi-book input requires 2 through 1024 members",
            HELP,
        ));
    }
    let mut entities = BTreeSet::new();
    let mut specs = Vec::with_capacity(members.len());
    for member in members {
        fields(
            member,
            &[
                "entity",
                "book",
                "period",
                "known_at",
                "mapping_version",
                "accounts",
                "book_id",
            ],
            "member",
        )?;
        let entity = text(member, "entity")?.to_string();
        if !entities.insert(entity.clone()) {
            return Err(usage(format!("duplicate group entity {entity}"), HELP));
        }
        let directory = text(member, "book")?.to_string();
        let period = text(member, "period")?.to_string();
        let known_at = CommitSeq(positive_u64(member, "known_at")?);
        let mapping_version = positive_u64(member, "mapping_version")?;
        let Some(Json::Obj(mapping)) = member.get("accounts") else {
            return Err(usage(
                "member accounts must map source account codes to group account codes",
                HELP,
            ));
        };
        let mut sources = BTreeSet::new();
        let mut accounts = Vec::with_capacity(mapping.len());
        for (source, destination) in mapping {
            let Some(destination) = destination.as_str() else {
                return Err(usage("mapped group account codes must be strings", HELP));
            };
            if source.is_empty()
                || source.trim() != source
                || destination.is_empty()
                || destination.trim() != destination
                || !sources.insert(source.as_str())
            {
                return Err(usage(
                    "account mappings require unique, nonempty source codes and nonempty group codes without surrounding whitespace",
                    HELP,
                ));
            }
            accounts.push((source.clone(), destination.to_string()));
        }
        accounts.sort();
        let expected_book = member
            .get("book_id")
            .map(|value| {
                let Some(raw) = value.as_str() else {
                    return Err(usage(
                        "member book_id must be a 32-character hex string",
                        HELP,
                    ));
                };
                super::parse_id128_hex(raw, "member book_id")
            })
            .transpose()?;
        specs.push(MemberSpec {
            entity,
            directory,
            period,
            known_at,
            mapping_version,
            accounts,
            expected_book,
        });
    }
    Ok(specs)
}
fn canonical(path: &Path) -> Result<PathBuf, Fail> {
    path.canonicalize().map_err(|error| {
        Fail::Environment(format!(
            "cannot resolve native member book directory {}: {error}",
            path.display()
        ))
    })
}

fn directories(
    files: &Files,
    group_directory: &Path,
    group_id: Id128,
    specs: &[MemberSpec],
) -> Result<Vec<PathBuf>, Fail> {
    let mut paths = BTreeSet::from([canonical(group_directory)?]);
    let mut identities = BTreeSet::from([group_id]);
    let mut result = Vec::with_capacity(specs.len());
    for spec in specs {
        if let Some(expected) = spec.expected_book
            && !identities.insert(expected)
        {
            return Err(usage(
                "member book_id values must be distinct from one another and the group book",
                HELP,
            ));
        }
        let directory = files.resolve(&spec.directory);
        if !Lease::is_book_dir(&directory) {
            return Err(Fail::Environment(format!(
                "member {} is not a FrankenAccounting book directory: {}",
                spec.entity,
                directory.display()
            )));
        }
        let directory = canonical(&directory)?;
        if !paths.insert(directory.clone()) {
            return Err(usage(
                "member directories must be distinct from one another and the group book",
                HELP,
            ));
        }
        result.push(directory);
    }
    Ok(result)
}

fn source(
    directory: &Path,
    lease_name: &str,
    spec: &MemberSpec,
    principal: VId,
    capability: &Capability,
    seen: &mut BTreeSet<Id128>,
) -> Result<NativeConsolidationMember, Fail> {
    // Read/whole-book authority is checked before any member file. A live
    // writer is a conflict, including when a member's key file is unreadable.
    fa_policy::require(
        capability,
        fa_policy::Op::Read,
        "reading a consolidation member",
    )
    .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    if let Some(holder) = Lease::holder(directory, lease_name) {
        return Err(LeaseError::Held {
            path: directory.join(lease_name),
            holder,
        }
        .refusal(directory)
        .into());
    }
    let keys = BookKeys::load(&directory.join("book.keys"))?;
    let _lease = match Lease::acquire(
        directory,
        lease_name,
        &format!("fa pid={} multi-book member", std::process::id()),
    ) {
        Ok(lease) => lease,
        Err(error @ LeaseError::Held { .. }) => return Err(error.refusal(directory).into()),
        Err(error @ LeaseError::Io { .. }) => {
            return Err(Fail::Environment(format!(
                "cannot acquire consolidation member lease: {error}"
            )));
        }
    };
    let mut book = Book::open_dir(directory, keys, Entropy::production())?;
    admit_whole_book_read(
        &book,
        capability,
        &[],
        "reading a native consolidation member",
    )?;
    let actual = book.context().book_id;
    if spec
        .expected_book
        .is_some_and(|expected| expected != actual)
    {
        return Err(usage(
            format!(
                "member {} book_id does not match the opened book {}",
                spec.entity,
                actual.to_hex()
            ),
            HELP,
        ));
    }
    if !seen.insert(actual) {
        return Err(usage(
            "member book identities must be distinct from one another and the group book",
            HELP,
        ));
    }
    let source =
        book.consolidation_source(principal, capability, &spec.period, Some(spec.known_at))??;
    // The source owns its authenticated immutable fold; the member handle and
    // lease can close before the next independent snapshot is loaded.
    Ok(NativeConsolidationMember {
        entity_code: spec.entity.clone(),
        source,
        mapping_version: spec.mapping_version,
        account_mapping: spec.accounts.clone(),
    })
}

pub(super) fn command(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if ctx.authority().is_some() || ctx.routed_through_daemon() {
        return Err(host_only());
    }
    options(args)?;
    let input = args.require("--input", "members.json or -")?;
    let period = args.require("--period", "one group period")?;
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read"])?;
    let (group_directory, _) = ctx.books.locate(args)?;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_whole_book_read(book, &capability, &[], "consolidating native member books")
    })?;
    let (known_at, _) = known_at_flag(args, &book, &ctx.out)?;
    let document = ctx.files.read_text(input)?;
    let specs = parse(&parse_json(input, &document)?)?;
    let group_id = book.context().book_id;
    let directories = directories(&ctx.files, &group_directory, group_id, &specs)?;
    let lease_name = crate::verbs::registry()
        .map_err(|error| Fail::Internal(error.to_string()))?
        .daemon
        .lease
        .clone();
    let mut seen = BTreeSet::from([group_id]);
    let mut members = Vec::with_capacity(specs.len());
    for (spec, directory) in specs.iter().zip(&directories) {
        members.push(source(
            directory,
            &lease_name,
            spec,
            principal,
            &capability,
            &mut seen,
        )?);
    }
    let report =
        book.consolidate_member_books(principal, &capability, period, known_at, &members)??;
    super::render_native_multi_book(&ctx.out, &book, &report)
}
