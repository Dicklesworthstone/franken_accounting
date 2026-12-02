//! `fa principal key new|add` (plan §14.5 non-repudiation, bead fa-kae): a
//! principal's Ed25519 signing key, made and held by the client, and its
//! registration as the next generation of the principal's key chain. Once a
//! principal has a key, `fa approve --proposal <digest> --sign-key <file>`
//! signs its approvals; the kernel refuses its unsigned ones.
//!
//! Key creation and registration read or write a secret on the host and
//! remain direct-only. Single proposal and native entry approvals can use a detached signature
//! through `fad`; the client retains its key and the daemon verifies it.

use fa_time::DateDay;

use crate::args::Args;
use crate::cli::{Ctx, Fail, Files, date_flag, hex, usage};
use crate::json::{Json, s};

const NEW_EXAMPLE: &str = "fa principal key new --out <new key file> --json";
const ADD_EXAMPLE: &str = "fa principal key add --sign-key <key file> [--endorse-key <current key file>] [--as <principal>] [--date YYYY-MM-DD] [--key K] [--description <text>] --book <dir> --json";
const KEY_FIX: &str = "make one with fa principal key new --out <new file>";

/// `fa principal …`.
pub(crate) fn principal_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let action = args.positional.get(2).map(String::as_str);
    match (args.positional.get(1).map(String::as_str), action) {
        (Some("key"), Some("new")) => key_new(ctx, args),
        (Some("key"), Some("add")) => key_add(ctx, args),
        _ => Err(usage(
            "principal key takes new or add",
            format!("{NEW_EXAMPLE}, then {ADD_EXAMPLE}"),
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

/// A principal's key file ([`crate::notary::load_key_file`]).
pub(crate) fn load_principal_key(
    ctx: &Ctx<'_>,
    args: &Args,
    flag: &str,
) -> Result<Option<fa::SigningKey>, Fail> {
    load_principal_key_from_files(&ctx.files, ctx.routed_through_daemon(), args, flag)
}

/// Read the client key after current admission while the caller holds its
/// Book. The ordinary loader above keeps the same validation and daemon rule.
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

/// Make `book` sign every approval and attestation it records with `key`,
/// the `--sign-key` file [`load_principal_key`] read before the book opened
/// (plan §14.5, fa-kae).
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
    let key = load_principal_key(ctx, args, "--sign-key")?
        .ok_or_else(|| usage("principal key add needs --sign-key <key file>", ADD_EXAMPLE))?;
    let endorse = load_principal_key(ctx, args, "--endorse-key")?;
    let capability = ctx.capability(args, &["approve"])?;
    let principal = capability.holder();
    let mut book = ctx.books.open(args)?;
    let chain = book.principal_keys(principal)?;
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
    let default_date = book
        .spec()?
        .opening_date
        .or_else(|| book.periods().ok()?.first().map(|p| p.start))
        .unwrap_or(DateDay(0));
    let date = date_flag(args, default_date)?;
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

/// Public preparation and detached submission for one digest or reviewed entry.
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
    let target = signing_target(
        args,
        &ctx.files,
        ctx.authority().is_some() || ctx.routed_through_daemon(),
    )?;
    let mut book = match &target {
        SigningTarget::Digest(_) => ctx.books.open(args)?,
        SigningTarget::Entry(entry) => ctx.books.open_admitted(args, |book| {
            book.admit_entry_approval(&capability, entry.proposal())??;
            Ok(())
        })?,
    };
    if prepare {
        let request = match &target {
            SigningTarget::Digest(digest) => {
                book.prepare_approval_signature(&capability, *digest)??
            }
            SigningTarget::Entry(entry) => {
                book.prepare_entry_approval_signature(&capability, entry.proposal())??
            }
        };
        let body = request.approval.canonical_bytes().map_err(|error| {
            Fail::Internal(format!("cannot encode the admitted approval: {error}"))
        })?;
        ctx.out.at_book(&book)?;
        ctx.out.event(
            "approval_signing_request",
            vec![
                ("approval", s(hex(&body))),
                ("generation", Json::Int(i128::from(request.generation))),
                ("key_id", s(hex(&request.key_id))),
                ("public_key", s(hex(&request.public_key))),
            ],
            "Approval signing request prepared; no approval was recorded. Sign with the client's registered key and submit the unchanged proposal with --approval-signature.",
        );
    } else if let Some(signature) = signature {
        let approved = match &target {
            SigningTarget::Digest(digest) => {
                book.approve_detached(capability, *digest, signature)??
            }
            SigningTarget::Entry(entry) => {
                book.approve_entry_detached(capability, entry.proposal(), signature)??
            }
        };
        crate::cli::emit_approved(&ctx.out, &book, approved)?;
    }
    Ok(true)
}

pub(crate) const APPROVAL_SIGNING_EXAMPLE: &str = "fa approve --proposal <64-hex> --sign-key <client key file> --token <holder token> --book <dir> --via fad";

pub(crate) enum SigningTarget {
    Digest([u8; 32]),
    Entry(Box<fa::PostIntent>),
}

/// Only a complete, approval-free native entry can establish payload scope.
/// Other review formats retain their own admission rules.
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
            "detached entry signing requires one --review with its independent --digest",
            APPROVAL_SIGNING_EXAMPLE,
        ));
    }
    let digest =
        crate::cli::parse_digest(args.require("--digest", "<review_digest>")?, "--digest")?;
    let bytes = crate::cli::read_review_bytes(files, path, bound)?;
    Ok(SigningTarget::Entry(Box::new(
        crate::cli::checked_entry_approval_review(&bytes, digest)?,
    )))
}

pub(crate) fn single_approval_digest(args: &Args) -> Result<[u8; 32], Fail> {
    if args.positional.as_slice() != ["approve"]
        || args.flag_all("--proposal").len() != 1
        || ["--proposals", "--review", "--digest"]
            .iter()
            .any(|flag| args.flag(flag).is_some())
    {
        return Err(usage(
            "supply one --proposal digest or a native entry --review with its --digest; grouped proposals require direct signing",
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
