//! `fa principal key new|add|retire` (plan §14.5 non-repudiation): a
//! principal's Ed25519 signing key, made and held by the client, and its
//! registration as the next generation of the principal's key chain. A
//! principal needs a key to approve: `fa approve --proposal <digest>
//! --sign-key <file>` signs, and the kernel refuses an unsigned approval or
//! one by a principal with no key (fa-z46b). Distinct keys do not prove
//! distinct people: one person can register two.
//!
//! Key creation and registration read or write a secret on the host and
//! remain direct-only. Single proposal and native entry approvals can use a detached signature
//! through `fad`; the client retains its key and the daemon verifies it.

use fa_time::DateDay;
use fgdb_types::CommitSeq;

use crate::args::Args;
use crate::cli::{Ctx, Fail, Files, date_flag, hex, usage};
use crate::json::{Json, s};

const NEW_EXAMPLE: &str = "fa principal key new --out <new key file> --json";
const ADD_EXAMPLE: &str = "fa principal key add --sign-key <key file> [--endorse-key <current key file>] [--as <principal>] [--date YYYY-MM-DD] [--key K] [--description <text>] --book <dir> --json";
pub(crate) const RETIRE_EXAMPLE: &str = "fa principal key retire --sign-key <current key file> --token <holder token> --book <dir> --via fad --json";
const REGISTER_EXAMPLE: &str = "fa principal register --name <principal> --kind human|service|agent [--program <name>] [--model-family <family>] [--parent-session <id>] [--generation <n>] [--date YYYY-MM-DD] [--key K] [--description <text>] --as <steward> --grant issue_capability --book <dir> --json";
const SHOW_EXAMPLE: &str =
    "fa principal show --name <principal> [--as-known-at <seq>] --book <dir> --json";
const KEY_FIX: &str = "make one with fa principal key new --out <new file>";

/// `fa principal …`.
pub(crate) fn principal_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let sub = args.positional.get(1).map(String::as_str);
    let action = args.positional.get(2).map(String::as_str);
    match (sub, action) {
        (Some("key"), Some("new")) => key_new(ctx, args),
        (Some("key"), Some("add")) => key_add(ctx, args),
        (Some("key"), Some("retire")) => key_retire(ctx, args),
        (Some("register"), None) => principal_register(ctx, args),
        (Some("show"), None) => principal_show(ctx, args),
        (Some("key"), _) => Err(usage(
            "principal key takes new, add or retire",
            format!("{NEW_EXAMPLE}, {ADD_EXAMPLE}, or {RETIRE_EXAMPLE}"),
        )),
        _ => Err(usage(
            "principal takes key (new|add|retire), register, or show",
            format!("{REGISTER_EXAMPLE}, {SHOW_EXAMPLE}, or {NEW_EXAMPLE}"),
        )),
    }
}

/// A signing key is the client's: refuse to read one inside `fad`.
pub(crate) fn refuse_in_daemon(ctx: &Ctx<'_>, flag: &str) -> Result<(), Fail> {
    refuse_daemon_key(ctx.routed_through_daemon(), flag)
}

fn refuse_daemon_key(routed_through_daemon: bool, flag: &str) -> Result<(), Fail> {
    if routed_through_daemon {
        return Err(usage(
            format!(
                "{flag} names a principal's signing key, which the client holds and fad never reads"
            ),
            "run this command with --via direct (stop the book's fad first if it holds the writer lease)",
        ));
    }
    Ok(())
}

/// Read the client key after direct admission or validation of a daemon
/// signing request. The daemon receives a detached signature.
pub(crate) fn load_principal_key_from_files(
    files: &Files,
    routed_through_daemon: bool,
    args: &Args,
    flag: &str,
) -> Result<Option<fa::SigningKey>, Fail> {
    match args.flag_all(flag).as_slice() {
        [] => Ok(None),
        [path] => {
            refuse_daemon_key(routed_through_daemon, flag)?;
            crate::notary::load_key_file(files, path, "a principal key file", KEY_FIX).map(Some)
        }
        _ => Err(usage(format!("only one {flag}"), ADD_EXAMPLE)),
    }
}

/// Make `book` sign its approvals and attestations with the client key read
/// by [`load_principal_key_from_files`] (plan §14.5, fa-kae).
pub(crate) fn sign_with(book: &mut fa::Book, key: Option<fa::SigningKey>) {
    if let Some(key) = key {
        book.sign_with_principal_key(key);
    }
}

/// `fa principal key new --out <new file>`: a new Ed25519 key from the
/// operating system's entropy in a new 0600 file. No book is opened.
fn key_new(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 3 || args.flag_all("--out").len() != 1 {
        return Err(usage(
            "principal key new takes exactly one --out and no other argument",
            NEW_EXAMPLE,
        ));
    }
    refuse_in_daemon(ctx, "--out")?;
    let out = args.require("--out", "a new file for the key")?;
    let public = crate::notary::write_new_key_file(&ctx.files, out, "principal key", NEW_EXAMPLE)?;
    let key_id = fa_policy::principal_key::key_id(&public);
    ctx.out.event(
        "principal_key_created",
        vec![
            ("public_key", s(hex(&public))),
            ("key_id", s(hex(&key_id))),
            ("out", s(out)),
        ],
        &format!(
            "Principal key written to {out} (0600). Register it with fa principal key add --sign-key {out}; key id {}.",
            hex(&key_id)
        ),
    );
    Ok(())
}

/// `fa principal key add --sign-key <file> [--endorse-key <file>]`: journal
/// the key as the next generation of the acting principal's chain, proved
/// by the key itself and, to rotate, endorsed by the current key.
fn key_add(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 3 {
        return Err(usage(
            "principal key add takes no positional argument",
            ADD_EXAMPLE,
        ));
    }
    if args.flag("--sign-key").is_none() {
        return Err(usage(
            "principal key add needs --sign-key <key file>",
            ADD_EXAMPLE,
        ));
    }
    let routed = ctx.routed_through_daemon();
    let capability = ctx.capability(args, &["approve"])?;
    let principal = capability.holder();
    let mut key = None;
    let mut endorse = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_key_control(book, &capability)?;
        key = Some(
            load_principal_key_from_files(&ctx.files, routed, args, "--sign-key")?.ok_or_else(
                || usage("principal key add needs --sign-key <key file>", ADD_EXAMPLE),
            )?,
        );
        endorse = load_principal_key_from_files(&ctx.files, routed, args, "--endorse-key")?;
        Ok(())
    })?;
    let key =
        key.ok_or_else(|| Fail::Internal("principal signing key missing after admission".into()))?;
    let chain = book.principal_keys(&capability, principal)??;
    // Re-adding a key the chain holds is a retry: it answers with the
    // recorded generation, endorsed as it was.
    let retry = chain.iter().any(|g| g.key.public_key == key.public_key());
    match (chain.len(), &endorse) {
        _ if retry => {}
        (0, Some(_)) => {
            return Err(usage(
                "the principal has no signing key yet, so there is nothing to endorse with",
                "register the first key with --sign-key alone",
            ));
        }
        (n, None) if n > 0 => {
            return Err(usage(
                format!(
                    "the principal already has {n} key generation(s): a new key must be endorsed by the current one"
                ),
                "add --endorse-key <the current key file>",
            ));
        }
        _ => {}
    }
    let date = key_control_date(args, &book, &capability)?;
    let public = key.public_key();
    let key_id = fa_policy::principal_key::key_id(&public);
    let idempotency_key = args.flag("--key").map_or_else(
        || [b"principal-key:".as_slice(), &key_id].concat(),
        |k| k.as_bytes().to_vec(),
    );
    let default_desc = format!("principal signing key {}", hex(&key_id));
    let description = args.flag("--description").unwrap_or(&default_desc);
    let registered = book.register_principal_key(
        capability,
        &key,
        endorse.as_ref(),
        date,
        &idempotency_key,
        description,
    )??;
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "principal_key_registered",
        vec![
            ("principal", s(format!("{:032x}", principal.0))),
            ("generation", Json::Int(i128::from(registered.generation))),
            ("key_id", s(hex(&registered.key_id))),
            ("public_key", s(hex(&public))),
            (
                "control_entry",
                s(format!("{:032x}", registered.control_entry.0)),
            ),
            (
                "recorded_at",
                Json::Int(i128::from(registered.recorded_at.0)),
            ),
            ("already_recorded", Json::Bool(registered.already_recorded)),
        ],
        &format!(
            "signing key {} is generation {} of principal {:032x} ({}); its approvals must now be signed with it",
            hex(&registered.key_id),
            registered.generation,
            principal.0,
            if registered.already_recorded {
                "already recorded"
            } else {
                "recorded"
            }
        ),
    );
    Ok(())
}

fn admit_key_control(book: &fa::Book, capability: &fa_policy::Capability) -> Result<(), Fail> {
    fa_policy::admit_class(
        capability,
        &fa_policy::Intent {
            principal: capability.holder(),
            trunk: true,
            op: fa_policy::Op::Approve,
            book: book.context().book_id,
            legs: &[],
        },
        fa_model::EntryClass::POLICY_CONTROL,
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.admit_current(capability)??;
    Ok(())
}

fn key_control_date(
    args: &Args,
    book: &fa::Book,
    capability: &fa_policy::Capability,
) -> Result<DateDay, Fail> {
    if args.flag("--date").is_some() {
        return date_flag(args, DateDay(0));
    }
    let default_date = book
        .opening_date()
        .or_else(|| {
            book.periods(capability)
                .ok()
                .and_then(Result::ok)
                .and_then(|p| p.first().map(|p| p.start))
        })
        .unwrap_or(DateDay(0));
    date_flag(args, default_date)
}

fn opt_str(v: Option<&str>) -> Json {
    v.map_or(Json::Null, s)
}

fn reject_flags(args: &Args, forbidden: &[&str], example: &str) -> Result<(), Fail> {
    for flag in forbidden {
        if args.flag(flag).is_some() || args.switch(flag) {
            return Err(usage(
                format!("{flag} does not apply to this principal subcommand"),
                example,
            ));
        }
    }
    Ok(())
}

fn admit_principal_register(
    book: &fa::Book,
    capability: &fa_policy::Capability,
) -> Result<(), Fail> {
    fa_policy::admit_class(
        capability,
        &fa_policy::Intent {
            principal: capability.holder(),
            trunk: true,
            op: fa_policy::Op::IssueCapability,
            book: book.context().book_id,
            legs: &[],
        },
        fa_model::EntryClass::POLICY_CONTROL,
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.admit_current(capability)??;
    Ok(())
}

fn admit_principal_read(
    book: &fa::Book,
    capability: &fa_policy::Capability,
    known_at: Option<CommitSeq>,
) -> Result<(), Fail> {
    let mut reach = fa_policy::Reach::whole_book(true);
    if let Some(seq) = known_at {
        reach.observes = fa_policy::Observes::At(seq);
    }
    fa_policy::admit_read(capability, capability.holder(), book.context().book_id)
        .and_then(|()| fa_policy::reach(capability, &reach, None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.admit_current(capability)??;
    Ok(())
}

/// `fa principal register --name <principal> --kind human|service|agent …`:
/// journal an immutable `Principal` metadata generation (`fa-651f`, plan §4.6,
/// §14.3) that drives live `model_family` SoD enforcement.
fn principal_register(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "principal register takes no positional arguments beyond `register`",
            REGISTER_EXAMPLE,
        ));
    }
    reject_flags(
        args,
        &[
            "--out",
            "--sign-key",
            "--endorse-key",
            "--retirement-proof",
            "--prepare-retirement",
            "--as-known-at",
        ],
        REGISTER_EXAMPLE,
    )?;
    for flag in [
        "--name",
        "--kind",
        "--program",
        "--model-family",
        "--parent-session",
        "--generation",
        "--date",
        "--key",
        "--description",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(format!("only one {flag}"), REGISTER_EXAMPLE));
        }
    }
    let name = args.require("--name", "principal display name")?;
    let kind_text = args.require("--kind", "human|service|agent")?;
    let kind = fa::PrincipalKind::from_name(kind_text).ok_or_else(|| {
        usage(
            format!("unknown principal --kind `{kind_text}`; choose human, service, or agent"),
            REGISTER_EXAMPLE,
        )
    })?;
    let generation = match args.flag("--generation") {
        None => 0u32,
        Some(raw) => {
            let parsed = raw.parse::<u32>().map_err(|_| {
                usage(
                    "--generation must be a nonnegative integer",
                    REGISTER_EXAMPLE,
                )
            })?;
            if parsed.to_string() != raw {
                return Err(usage(
                    "--generation must use canonical unsigned decimal",
                    REGISTER_EXAMPLE,
                ));
            }
            parsed
        }
    };
    let program = args.flag("--program").map(ToOwned::to_owned);
    let model_family = args.flag("--model-family").map(ToOwned::to_owned);
    let parent_session = args.flag("--parent-session").map(ToOwned::to_owned);

    // Steward principal registration never auto-grants `issue_capability`:
    // callers must hold it explicitly via `--grant issue_capability` or an
    // issued Human token (matching `fa capability issue|revoke`).
    let capability = ctx.capability(args, &["read"])?;
    let mut book = ctx
        .books
        .open_admitted(args, |book| admit_principal_register(book, &capability))?;
    let record = fa::PrincipalRecord::new(
        book.context().book_id,
        kind,
        name,
        program,
        model_family,
        parent_session,
        generation,
    );
    let date = key_control_date(args, &book, &capability)?;
    let default_key = format!("principal:{name}:gen:{generation}");
    let idempotency_key = args
        .flag("--key")
        .map_or_else(|| default_key.into_bytes(), |k| k.as_bytes().to_vec());
    let default_desc = format!(
        "register {} principal {} generation {}",
        kind.as_str(),
        name,
        generation
    );
    let description = args.flag("--description").unwrap_or(&default_desc);
    let recorded = book.register_principal(
        capability,
        record.clone(),
        date,
        &idempotency_key,
        description,
    )??;
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "principal_registered",
        vec![
            ("principal", s(format!("{:032x}", recorded.principal.0))),
            (
                "principal_vertex",
                s(format!("{:032x}", recorded.principal_vertex.0)),
            ),
            ("generation", Json::Int(i128::from(recorded.generation))),
            ("kind", s(record.kind.as_str())),
            ("display_name", s(&record.display_name)),
            ("program", opt_str(record.program.as_deref())),
            ("model_family", opt_str(record.model_family.as_deref())),
            ("parent_session", opt_str(record.parent_session.as_deref())),
            ("record_digest", s(hex(&recorded.record_digest))),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control_entry.0)),
            ),
            ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
        ],
        &format!(
            "principal {} ({}, {:032x}) generation {} {} at seq {}",
            record.display_name,
            record.kind.as_str(),
            recorded.principal.0,
            recorded.generation,
            if recorded.already_recorded {
                "already recorded"
            } else {
                "recorded"
            },
            recorded.recorded_at.0
        ),
    );
    Ok(())
}

/// `fa principal show --name <principal> [--as-known-at <seq>]`:
/// Doctrine-8 capability-admitted read of a principal's journaled metadata.
fn principal_show(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "principal show takes no positional arguments beyond `show`",
            SHOW_EXAMPLE,
        ));
    }
    reject_flags(
        args,
        &[
            "--out",
            "--sign-key",
            "--endorse-key",
            "--retirement-proof",
            "--prepare-retirement",
            "--kind",
            "--program",
            "--model-family",
            "--parent-session",
            "--generation",
            "--date",
            "--key",
            "--description",
        ],
        SHOW_EXAMPLE,
    )?;
    for flag in ["--name", "--as-known-at"] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(format!("only one {flag}"), SHOW_EXAMPLE));
        }
    }
    let name = args.require("--name", "principal display name")?;
    let known_at = match args.flag("--as-known-at") {
        None | Some("HEAD") => None,
        Some(raw) => {
            if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err(usage(
                    "--as-known-at requires HEAD or a recorded commit sequence",
                    SHOW_EXAMPLE,
                ));
            }
            let seq = raw.parse::<u64>().map_err(|_| {
                usage(
                    "--as-known-at requires HEAD or a recorded commit sequence",
                    SHOW_EXAMPLE,
                )
            })?;
            Some(CommitSeq(seq))
        }
    };
    let principal = fa_model::principal_vid(name);
    let capability = ctx.capability(args, &["read"])?;
    let book = ctx.books.open_admitted_unstamped(args, |book| {
        admit_principal_read(book, &capability, known_at)
    })?;
    let registered = match known_at {
        Some(seq) => book.principal_at(&capability, principal, seq)??,
        None => book.current_principal(&capability, principal)??,
    };
    match known_at {
        Some(seq) => ctx.out.at_prefix(&book, seq),
        None => ctx.out.at_book(&book)?,
    }
    match registered {
        Some(reg) => {
            let rec = &reg.record;
            ctx.out.event(
                "principal_detail",
                vec![
                    ("principal", s(format!("{:032x}", principal.0))),
                    ("found", Json::Bool(true)),
                    (
                        "principal_vertex",
                        s(format!("{:032x}", reg.principal_vertex.0)),
                    ),
                    ("generation", Json::Int(i128::from(rec.generation))),
                    ("kind", s(rec.kind.as_str())),
                    ("display_name", s(&rec.display_name)),
                    ("program", opt_str(rec.program.as_deref())),
                    ("model_family", opt_str(rec.model_family.as_deref())),
                    ("parent_session", opt_str(rec.parent_session.as_deref())),
                    ("control_entry", s(format!("{:032x}", reg.control_entry.0))),
                    ("recorded_at", Json::Int(i128::from(reg.recorded_at.0))),
                ],
                &format!(
                    "principal {} ({}, {:032x}) generation {} recorded at seq {} (model_family={})",
                    rec.display_name,
                    rec.kind.as_str(),
                    principal.0,
                    rec.generation,
                    reg.recorded_at.0,
                    rec.model_family.as_deref().unwrap_or("none")
                ),
            );
        }
        None => {
            ctx.out.event(
                "principal_detail",
                vec![
                    ("principal", s(format!("{:032x}", principal.0))),
                    ("found", Json::Bool(false)),
                    ("principal_vertex", Json::Null),
                    ("generation", Json::Null),
                    ("kind", Json::Null),
                    ("display_name", Json::Null),
                    ("program", Json::Null),
                    ("model_family", Json::Null),
                    ("parent_session", Json::Null),
                    ("control_entry", Json::Null),
                    ("recorded_at", Json::Null),
                ],
                &format!("principal {name} ({:032x}) is not registered", principal.0),
            );
        }
    }
    Ok(())
}

fn key_retire(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    use fa_policy::principal_key::PrincipalKeyRetirement;
    let prepare = args.switch("--prepare-retirement");
    let proof = args.flag("--retirement-proof");
    let local = args.flag("--sign-key").is_some();
    if args.positional.len() != 3
        || args.flag_all("--sign-key").len() > 1
        || args.flag_all("--retirement-proof").len() > 1
        || usize::from(prepare) + usize::from(proof.is_some()) + usize::from(local) != 1
    {
        return Err(usage(
            "choose one of --sign-key, --prepare-retirement or --retirement-proof",
            RETIRE_EXAMPLE,
        ));
    }
    if args.flag("--out").is_some() || args.flag("--endorse-key").is_some() {
        return Err(usage(
            "--out and --endorse-key belong to key creation and rotation",
            RETIRE_EXAMPLE,
        ));
    }
    if local {
        refuse_in_daemon(ctx, "--sign-key")?;
    }
    let signed = proof
        .map(|hex| {
            let bytes: [u8; 136] = crate::proof::fixed_hex(hex, "retirement proof")?;
            PrincipalKeyRetirement::decode(&bytes).map_err(|error| {
                usage(format!("invalid retirement proof: {error}"), RETIRE_EXAMPLE)
            })
        })
        .transpose()?;
    let capability = ctx.capability(args, &["approve"])?;
    let principal = capability.holder();
    let mut key = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_key_control(book, &capability)?;
        if !prepare {
            key = load_principal_key_from_files(&ctx.files, false, args, "--sign-key")?;
            if signed.is_none() && key.is_none() {
                return Err(usage(
                    "supply a signing key or a signed retirement",
                    RETIRE_EXAMPLE,
                ));
            }
        }
        Ok(())
    })?;
    if prepare {
        // Keep the last generation visible here so an exact signed retirement
        // can be retried after publication. Submission rechecks its identity.
        let generation = book
            .principal_keys(&capability, principal)??
            .pop()
            .ok_or_else(|| {
                Fail::Refusal(fa_journal::Refusal::new(
                    fa_journal::refusal::code::PRINCIPAL_KEY,
                    fa_journal::exit::USAGE,
                    "the principal has no registered signing key to retire",
                    "plan §14.5; fa-668r",
                    "use the token for the principal whose registered key is being retired",
                ))
            })?;
        ctx.out.at_book(&book)?;
        ctx.out.event(
            "principal_key_retirement_request",
            vec![
                ("principal", s(format!("{:032x}", principal.0))),
                (
                    "generation",
                    Json::Int(i128::from(generation.key.generation)),
                ),
                ("key_id", s(hex(&generation.key.key_id()))),
                ("public_key", s(hex(&generation.key.public_key))),
            ],
            "Prepared the public retirement request. The client signs it before publication.",
        );
        return Ok(());
    }
    let key_id = signed
        .as_ref()
        .map(|retirement| retirement.key_id)
        .or_else(|| {
            key.as_ref()
                .map(|key| fa_policy::principal_key::key_id(&key.public_key()))
        })
        .ok_or_else(|| {
            usage(
                "supply a signing key or a signed retirement",
                RETIRE_EXAMPLE,
            )
        })?;
    let idempotency_key = args.flag("--key").map_or_else(
        || [b"principal-key-retire:".as_slice(), &key_id].concat(),
        |key| key.as_bytes().to_vec(),
    );
    let date = key_control_date(args, &book, &capability)?;
    let default_desc = format!("retire principal signing key {}", hex(&key_id));
    let description = args.flag("--description").unwrap_or(&default_desc);
    let retired = if let Some(retirement) = signed {
        book.retire_principal_key_detached(
            capability,
            retirement,
            date,
            &idempotency_key,
            description,
        )
    } else {
        let key = key.ok_or_else(|| usage("supply the current signing key", RETIRE_EXAMPLE))?;
        book.retire_principal_key(capability, &key, date, &idempotency_key, description)
    }??;
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "principal_key_retired",
        vec![
            ("principal", s(format!("{:032x}", principal.0))),
            ("generation", Json::Int(i128::from(retired.generation))),
            ("key_id", s(hex(&retired.key_id))),
            (
                "control_entry",
                s(format!("{:032x}", retired.control_entry.0)),
            ),
            ("recorded_at", Json::Int(i128::from(retired.recorded_at.0))),
            ("already_recorded", Json::Bool(retired.already_recorded)),
        ],
        &format!(
            "signing key {} retired at sequence {}",
            hex(&retired.key_id),
            retired.recorded_at.0,
        ),
    );
    Ok(())
}

/// Public preparation and detached submission for a proposal or saved review.
/// The kernel reconstructs the approval under current authority at publication;
/// no client-supplied body, epoch or identity is taken as authoritative.
pub(crate) fn detached_approval(ctx: &mut Ctx<'_>, args: &Args) -> Result<bool, Fail> {
    let prepare = args.switch("--prepare-signature");
    let signature = args.flag("--approval-signature");
    if !prepare && signature.is_none() {
        return Ok(false);
    }
    if args.flag("--sign-key").is_some()
        || (prepare && signature.is_some())
        || args.flag_all("--approval-signature").len() > 1
    {
        return Err(usage(
            "choose --prepare-signature or one --approval-signature; --sign-key performs the client exchange itself",
            APPROVAL_SIGNING_EXAMPLE,
        ));
    }
    let signature = signature.map(decode_approval_signature).transpose()?;
    let is_review = args.flag("--review").is_some();
    let operations: &[&str] = if is_review {
        &["read", "approve"]
    } else {
        &["approve"]
    };
    let capability = ctx.capability(args, operations)?;
    if is_review {
        for op in [fa_policy::Op::Read, fa_policy::Op::Approve] {
            fa_policy::require(&capability, op, "approving a saved review")
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        fa_policy::admit_direct_write(&capability)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        ctx.books.admit_current_before_input(args, &capability)?;
    }
    let target = signing_target(
        args,
        &ctx.files,
        ctx.authority().is_some() || ctx.routed_through_daemon(),
    )?;
    let mut book = match &target {
        SigningTarget::Digest(_)
        | SigningTarget::Settlement { .. }
        | SigningTarget::SettlementGroup { .. } => ctx.books.open_admitted(args, |book| {
            fa_policy::admit_base(
                &capability,
                &fa_policy::Intent {
                    principal: capability.holder(),
                    trunk: true,
                    op: fa_policy::Op::Approve,
                    book: book.context().book_id,
                    legs: &[],
                },
            )
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            if is_review {
                fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None)
                    .and_then(|()| fa_policy::require_class(&capability, None))
                    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            }
            book.admit_current(&capability)??;
            Ok(())
        })?,
        SigningTarget::Entry(entry) => ctx.books.open_admitted(args, |book| {
            book.admit_entry_approval(&capability, entry.proposal())??;
            Ok(())
        })?,
    };
    let content = match &target {
        SigningTarget::Digest(_) => crate::cli::ApprovalContent::DigestOnly,
        SigningTarget::Entry(entry) => {
            crate::cli::approval_content(&book, &capability, entry.proposal())?
        }
        SigningTarget::Settlement { review, .. } => {
            crate::cli::approval_content(&book, &capability, review.proposal())?
        }
        SigningTarget::SettlementGroup { review, .. } => {
            crate::cli::approval_content(&book, &capability, review.proposal())?
        }
    };
    if prepare {
        let request = match &target {
            SigningTarget::Digest(digest) => {
                book.prepare_approval_signature(&capability, *digest)??
            }
            SigningTarget::Entry(entry) => {
                book.prepare_entry_approval_signature(&capability, entry.proposal())??
            }
            SigningTarget::Settlement { review, digest } => {
                book.prepare_settlement_approval_signature(review, *digest, &capability)??
            }
            SigningTarget::SettlementGroup { review, digest } => {
                book.prepare_settlement_group_approval_signature(review, *digest, &capability)??
            }
        };
        let body = request.approval.canonical_bytes().map_err(|error| {
            Fail::Internal(format!("cannot encode the admitted approval: {error}"))
        })?;
        ctx.out.at_book(&book)?;
        let mut human = "Approval signing request prepared; no approval was recorded. Sign with the client's registered key and submit the unchanged proposal with --approval-signature.".to_string();
        let content = content.show(&ctx.out, &mut human);
        ctx.out.event(
            "approval_signing_request",
            vec![
                ("approval", s(hex(&body))),
                ("generation", Json::Int(i128::from(request.generation))),
                ("key_id", s(hex(&request.key_id))),
                ("public_key", s(hex(&request.public_key))),
                ("content", content),
            ],
            &human,
        );
    } else if let Some(signature) = signature {
        let approved = match &target {
            SigningTarget::Digest(digest) => {
                book.approve_detached(capability, *digest, signature)??
            }
            SigningTarget::Entry(entry) => {
                book.approve_entry_detached(capability, entry.proposal(), signature)??
            }
            SigningTarget::Settlement { review, digest } => {
                book.approve_settlement_detached(review, *digest, &capability, signature)??
            }
            SigningTarget::SettlementGroup { review, digest } => {
                book.approve_settlement_group_detached(review, *digest, &capability, signature)??
            }
        };
        crate::cli::emit_approved(&ctx.out, &book, approved, content)?;
    }
    Ok(true)
}

pub(crate) const APPROVAL_SIGNING_EXAMPLE: &str = "fa approve --proposal <64-hex> --sign-key <client key file> --token <holder token> --book <dir> --via fad";

pub(crate) enum SigningTarget {
    Digest([u8; 32]),
    Entry(Box<fa::PostIntent>),
    Settlement {
        review: Box<fa::SettlementReview>,
        digest: [u8; 32],
    },
    SettlementGroup {
        review: Box<fa::SettlementGroupReview>,
        digest: [u8; 32],
    },
}

/// Preserve each review type so the server can recheck its original admission laws.
pub(crate) fn signing_target(
    args: &Args,
    files: &Files,
    bound: bool,
) -> Result<SigningTarget, Fail> {
    let Some(path) = args.flag("--review") else {
        return single_approval_digest(args).map(SigningTarget::Digest);
    };
    if args.positional.as_slice() != ["approve"]
        || args.flag_all("--review").len() != 1
        || args.flag_all("--digest").len() != 1
        || args.flag("--proposal").is_some()
        || args.flag("--proposals").is_some()
    {
        return Err(usage(
            "detached review signing requires one --review with its independent --digest",
            APPROVAL_SIGNING_EXAMPLE,
        ));
    }
    let digest =
        crate::cli::parse_digest(args.require("--digest", "<review_digest>")?, "--digest")?;
    let bytes = crate::cli::read_review_bytes(files, path, bound)?;
    let (actual_digest, target) = if bytes.starts_with(b"FA-SETTLEMENT-GROUP-REVIEW\0") {
        let review = fa::SettlementGroupReview::decode(&bytes).map_err(|error| {
            usage(
                format!("invalid settlement group review: {error}"),
                APPROVAL_SIGNING_EXAMPLE,
            )
        })?;
        (
            review.digest(),
            SigningTarget::SettlementGroup {
                review: Box::new(review),
                digest,
            },
        )
    } else if bytes.starts_with(b"FA-SETTLEMENT-REVIEW\0") {
        let review = fa::SettlementReview::decode(&bytes).map_err(|error| {
            usage(
                format!("invalid settlement review: {error}"),
                APPROVAL_SIGNING_EXAMPLE,
            )
        })?;
        (
            review.digest(),
            SigningTarget::Settlement {
                review: Box::new(review),
                digest,
            },
        )
    } else {
        return Ok(SigningTarget::Entry(Box::new(
            crate::cli::checked_entry_approval_review(&bytes, digest)?,
        )));
    };
    if actual_digest.map_err(|error| Fail::Internal(error.to_string()))? != digest {
        return Err(usage(
            "settlement review digest does not match",
            APPROVAL_SIGNING_EXAMPLE,
        ));
    }
    Ok(target)
}

pub(crate) fn single_approval_digest(args: &Args) -> Result<[u8; 32], Fail> {
    if args.positional.as_slice() != ["approve"]
        || args.flag_all("--proposal").len() != 1
        || ["--proposals", "--review", "--digest"]
            .iter()
            .any(|flag| args.flag(flag).is_some())
    {
        return Err(usage(
            "supply one --proposal digest or an entry or settlement --review with its --digest; lists of independent proposal digests require direct signing",
            APPROVAL_SIGNING_EXAMPLE,
        ));
    }
    crate::cli::parse_digest(
        args.require("--proposal", "the independently reviewed proposal digest")?,
        "--proposal",
    )
}

pub(crate) fn encode_approval_signature(signature: &fa_policy::PrincipalSignature) -> String {
    format!(
        "{}:{}:{}",
        signature.generation,
        hex(&signature.key_id),
        hex(&signature.bytes),
    )
}

fn decode_approval_signature(text: &str) -> Result<fa_policy::PrincipalSignature, Fail> {
    let parts: Vec<_> = text.split(':').collect();
    if parts.len() != 3 {
        return Err(usage(
            "--approval-signature is generation:key_id:signature (decimal:64-hex:128-hex)",
            APPROVAL_SIGNING_EXAMPLE,
        ));
    }
    let generation = parts[0]
        .parse::<u32>()
        .map_err(|_| usage("invalid approval key generation", APPROVAL_SIGNING_EXAMPLE))?;
    if generation.to_string() != parts[0] {
        return Err(usage(
            "approval key generation must use canonical unsigned decimal",
            APPROVAL_SIGNING_EXAMPLE,
        ));
    }
    Ok(fa_policy::PrincipalSignature {
        scheme: fa_policy::principal_key::SCHEME_ED25519,
        generation,
        key_id: crate::proof::fixed_hex(parts[1], "approval key id")?,
        bytes: crate::proof::fixed_hex(parts[2], "approval signature")?,
    })
}
