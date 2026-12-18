//! CLI handlers for `fa document external-policy-set`,
//! `fa document external-policy-show`, and `fa document add-by-reference`
//! (plan §9.2, §13.6; `FA-INV-05.by-reference-downgrade`; bead `fa-oimc`).

use fa::{
    ActiveExternalEvidencePolicy, ExternalDocumentReference, ExternalEvidenceMode,
    ExternalEvidencePolicyActivationRequest, ExternalEvidencePolicyRecord,
};
use fa_journal::evidence::{Document, self_sourced};
use fa_model::{ApprovalRef, Entry, EntryClass, EntryPayload, Oid, Reader, Writer};
use fa_policy::{Capability, Intent, Observes, Op, Reach};
use fa_registry::document_stores::DocumentStores;
use fa_time::DateDay;
use fgdb_types::CommitSeq;

use crate::args::Args;
use crate::cli::{Ctx, Fail, date_flag, hex, read_plan_bytes, usage, write_post_plan};
use crate::json::{Json, obj, s};

use super::{DEFAULT_ROLE, hex32, named, parse_vid_arg, policy};

const PLAN_DOMAIN: &[u8; 25] = b"fa:ext-ev-policy-plan:v1\0";
const PLAN_VERSION: u16 = 1;

const SET_EXAMPLE: &str = "fa document external-policy-set --mode ByReferenceOnly|RetainCanonicalBytes --authority <64-hex-document-oid> --reason <text> [--date YYYY-MM-DD] [--key K] [--description <text>] --dry-run [--plan-out <new-file>] --grant rule_change --as <human> --book <dir> --json | fa document external-policy-set --plan <file|-> --approval <vid> --approval <vid> --grant rule_change --as <human> --book <dir> --json";
const SHOW_EXAMPLE: &str =
    "fa document external-policy-show [--as-known-at HEAD|<seq>] --book <dir> --json";
const ADD_BY_REF_EXAMPLE: &str = "fa document add-by-reference (<file|-> | --doc-commit <64-hex> --size <bytes>) [--store <id|name>] [--kind Invoice] [--mime application/pdf] [--grade AgentUpload|HumanUpload] --book <dir> --json";

fn reject_flags(args: &Args, forbidden: &[&str], example: &str) -> Result<(), Fail> {
    for flag in forbidden {
        if args.flag(flag).is_some() || args.switch(flag) {
            return Err(usage(
                format!("{flag} does not apply to this document subcommand"),
                example,
            ));
        }
    }
    Ok(())
}

fn parse_mode(text: &str) -> Result<ExternalEvidenceMode, Fail> {
    match text {
        "ByReferenceOnly" => Ok(ExternalEvidenceMode::ByReferenceOnly),
        "RetainCanonicalBytes" => Ok(ExternalEvidenceMode::RetainCanonicalBytes),
        _ => Err(usage(
            format!(
                "--mode `{text}` is not a registered external evidence mode (use ByReferenceOnly or RetainCanonicalBytes)"
            ),
            SET_EXAMPLE,
        )),
    }
}

fn parse_store(raw: Option<&str>) -> Result<u16, Fail> {
    let stores = DocumentStores::embedded()
        .map_err(|e| Fail::Internal(format!("embedded document_stores.toml: {e}")))?;
    let Some(spec) = raw else {
        return Ok(1);
    };
    if let Ok(id) = spec.parse::<u16>()
        && stores.get(id).is_some()
    {
        return Ok(id);
    }
    if let Some(store) = stores.stores.iter().find(|st| st.name == spec) {
        return Ok(store.id);
    }
    let choices: Vec<String> = stores
        .stores
        .iter()
        .map(|st| format!("{} ({})", st.id, st.name))
        .collect();
    Err(usage(
        format!(
            "--store `{spec}` is not registered in document_stores.toml (use one of: {})",
            choices.join(", ")
        ),
        ADD_BY_REF_EXAMPLE,
    ))
}

fn policy_date(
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

fn encode_plan(
    record: &ExternalEvidencePolicyRecord,
    proposal: &EntryPayload,
) -> Result<Vec<u8>, Fail> {
    let policy_bytes = record
        .canonical_bytes()
        .map_err(|e| Fail::Internal(format!("external evidence policy encode: {e}")))?;
    let entry_bytes = proposal
        .clone()
        .seal(Vec::new(), None)
        .and_then(|e| e.encode())
        .map_err(|e| Fail::Internal(format!("external evidence policy proposal encode: {e}")))?;
    let mut w = Writer::new();
    w.fixed(PLAN_DOMAIN)
        .u16(PLAN_VERSION)
        .bytes(&policy_bytes)
        .bytes(&entry_bytes);
    w.finish()
        .map_err(|e| Fail::Internal(format!("external evidence policy plan encode: {e}")))
}

fn decode_plan(bytes: &[u8]) -> Result<(ExternalEvidencePolicyRecord, EntryPayload), Fail> {
    let mut r = Reader::new(bytes);
    let decoded =
        (|| -> Result<(ExternalEvidencePolicyRecord, EntryPayload), fa_model::DecodeError> {
            let domain: [u8; 25] = r.fixed("external_evidence_policy_plan.domain")?;
            if domain != *PLAN_DOMAIN {
                return Err(r.invalid("external_evidence_policy_plan.domain"));
            }
            if r.u16("external_evidence_policy_plan.version")? != PLAN_VERSION {
                return Err(r.invalid("external_evidence_policy_plan.version"));
            }
            let policy_bytes = r
                .bytes(fa::MAX_PLAN_BYTES, "external_evidence_policy_plan.policy")?
                .to_vec();
            let entry_bytes = r
                .bytes(fa::MAX_PLAN_BYTES, "external_evidence_policy_plan.proposal")?
                .to_vec();
            let record = ExternalEvidencePolicyRecord::decode(&policy_bytes)?;
            let entry = Entry::decode(&entry_bytes)
                .map_err(|_| r.invalid("external_evidence_policy_plan.proposal"))?;
            if !entry.approvals.is_empty() || entry.plan_certificate.is_some() {
                return Err(r.invalid("external_evidence_policy_plan.proposal"));
            }
            Ok((record, entry.proposal))
        })()
        .and_then(|pair| {
            r.finish()?;
            Ok(pair)
        });
    decoded.map_err(|e| {
        usage(
            format!("--plan is not a canonical external-evidence-policy plan ({e})"),
            SET_EXAMPLE,
        )
    })
}

fn admit_policy_read(
    book: &fa::Book,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Result<(), Fail> {
    let mut reach = Reach::whole_book(true);
    if let Some(seq) = known_at {
        reach.observes = Observes::At(seq);
    }
    fa_policy::admit_read(capability, capability.holder(), book.context().book_id)
        .and_then(|()| fa_policy::reach(capability, &reach, None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.admit_current(capability)??;
    Ok(())
}

/// `fa document external-policy-set`: plan (`--dry-run [--plan-out <file>]`) or
/// activate (`--plan <file|-> --approval <vid> --approval <vid>`) an attested
/// book-level `ExternalEvidencePolicy` under dual Human control (`Op::RuleChange`).
pub(super) fn external_policy_set(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "document external-policy-set takes no positional arguments beyond `external-policy-set`",
            SET_EXAMPLE,
        ));
    }
    reject_flags(
        args,
        &[
            "--out",
            "--as-known-at",
            "--store",
            "--doc-commit",
            "--size",
            "--kind",
            "--mime",
            "--grade",
            "--floor-days",
            "--floor-commits",
            "--cadence-commits",
            "--cadence-days",
            "--seq",
            "--day",
        ],
        SET_EXAMPLE,
    )?;
    for flag in [
        "--mode",
        "--authority",
        "--reason",
        "--date",
        "--key",
        "--description",
        "--plan",
        "--plan-out",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(format!("only one {flag}"), SET_EXAMPLE));
        }
    }
    let approval_flags = args.flag_all("--approval");
    let is_dry = args.switch("--dry-run") || args.flag("--plan-out").is_some();
    if is_dry && (args.flag("--plan").is_some() || !approval_flags.is_empty()) {
        return Err(usage(
            "--dry-run / --plan-out prepares an external-evidence-policy activation plan and commits nothing",
            "commit with `fa document external-policy-set --plan <file> --approval <vid> --approval <vid> --grant rule_change`",
        ));
    }
    let from_plan = args.flag("--plan").is_some();
    if from_plan
        && (args.flag("--mode").is_some()
            || args.flag("--authority").is_some()
            || args.flag("--reason").is_some()
            || args.flag("--date").is_some()
            || args.flag("--key").is_some()
            || args.flag("--description").is_some())
    {
        return Err(usage(
            "--plan supplies the sealed external evidence policy and proposal; do not combine it with --mode, --authority, --reason, --date, --key, or --description",
            SET_EXAMPLE,
        ));
    }
    if let Some(plan_out) = args.flag("--plan-out")
        && (plan_out.is_empty() || plan_out == "-")
    {
        return Err(usage(
            "--plan-out names a new file; - is not an output file",
            SET_EXAMPLE,
        ));
    }

    // Never auto-grant `rule_change`: callers must hold it explicitly via
    // `--grant rule_change` or an issued Human token.
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["read"])?;
    let mut parsed: Option<(ExternalEvidencePolicyRecord, EntryPayload)> = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        if !is_dry {
            fa_policy::admit_direct_write(&capability)
                .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))?;
        }
        fa_policy::admit_class(
            &capability,
            &Intent {
                principal: who,
                trunk: true,
                op: Op::RuleChange,
                book: book.context().book_id,
                legs: &[],
            },
            EntryClass::POLICY_CONTROL,
        )
        .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))?;
        if !from_plan {
            admit_policy_read(book, &capability, None)?;
        } else {
            book.admit_current(&capability)??;
        }
        if let Some(plan_out) = args.flag("--plan-out")
            && std::fs::symlink_metadata(ctx.files.resolve(plan_out)).is_ok()
        {
            return Err(usage(
                format!(
                    "plan file {plan_out} already exists; an existing path is never overwritten"
                ),
                "choose a new --plan-out path",
            ));
        }

        let (record, proposal) = if let Some(plan_path) = args.flag("--plan") {
            let bytes = read_plan_bytes(
                &ctx.files,
                plan_path,
                PLAN_DOMAIN,
                "external evidence policy activation",
            )?;
            decode_plan(&bytes)?
        } else {
            let mode =
                parse_mode(args.require("--mode", "ByReferenceOnly or RetainCanonicalBytes")?)?;
            let authority_raw = args.require(
                "--authority",
                "64-hex OID of a held authority document authorizing this policy",
            )?;
            let authority_document = Oid(hex32(authority_raw, "--authority")?);
            let reason = args.require(
                "--reason",
                "trimmed justification for this external evidence policy",
            )?;
            let current: Option<ActiveExternalEvidencePolicy> =
                book.external_evidence_policy(&capability)??;
            let generation = match &current {
                None => 0u32,
                Some(active) => active.record.generation.checked_add(1).ok_or_else(|| {
                    usage("external evidence policy generation overflow", SET_EXAMPLE)
                })?,
            };
            let record = ExternalEvidencePolicyRecord::new(
                book.context().book_id,
                mode,
                who,
                authority_document,
                reason,
                generation,
            );
            if let Err(why) = record.check(generation, current.as_ref().map(|a| &a.record)) {
                return Err(usage(
                    format!("external evidence policy is invalid: {why}"),
                    SET_EXAMPLE,
                ));
            }
            let policy_digest = record
                .policy_digest()
                .map_err(|e| Fail::Internal(format!("external evidence policy digest: {e}")))?;
            let date = policy_date(args, book, &capability)?;
            let default_key = format!(
                "external-evidence-policy:gen:{generation}:{}",
                &hex(&policy_digest)[..16]
            );
            let key = args
                .flag("--key")
                .map_or_else(|| default_key.into_bytes(), |k| k.as_bytes().to_vec());
            let default_desc = format!(
                "activate external evidence policy generation {generation} ({})",
                record.mode.as_str()
            );
            let desc_text = args.flag("--description").unwrap_or(&default_desc);
            let proposal = book.prepare_external_evidence_policy_activation(
                &capability,
                who,
                &record,
                date,
                &key,
                desc_text,
            )??;
            (record, proposal)
        };
        parsed = Some((record, proposal));
        Ok(())
    })?;

    let (record, proposal) = parsed.ok_or_else(|| {
        Fail::Internal("external evidence policy activation plan missing after admission".into())
    })?;
    let policy_digest = record
        .policy_digest()
        .map_err(|e| Fail::Internal(format!("external evidence policy digest: {e}")))?;
    let digest = proposal
        .proposal_digest()
        .map_err(|e| Fail::Internal(format!("external evidence policy proposal digest: {e}")))?;

    if is_dry {
        let plan_bytes = encode_plan(&record, &proposal)?;
        let plan_out = args.flag("--plan-out");
        if let Some(path) = plan_out {
            write_post_plan(&ctx.files, path, &plan_bytes)?;
        }
        ctx.out.at_book(&book)?;
        let policy_hex = hex(&policy_digest);
        let digest_hex = hex(&digest);
        ctx.out.event(
            "external_evidence_policy_planned",
            vec![
                ("generation", Json::Int(i128::from(record.generation))),
                ("mode", s(record.mode.as_str())),
                ("accepted_by", s(format!("{:032x}", record.accepted_by.0))),
                ("authority_document", s(hex(&record.authority_document.0))),
                ("justification", s(&record.justification)),
                ("policy_digest", s(&policy_hex)),
                ("proposal_digest", s(&digest_hex)),
                ("bytes", s(hex(&plan_bytes))),
                ("plan", plan_out.map_or(Json::Null, s)),
            ],
            &format!(
                "Planned external evidence policy generation {} ({}, policy {}); two independent Human approvers bind proposal {digest_hex}.",
                record.generation,
                record.mode.as_str(),
                policy_hex,
            ),
        );
        return Ok(());
    }

    let approvals = approval_flags
        .iter()
        .map(|v| {
            Ok(ApprovalRef {
                approval_vid: parse_vid_arg(v, "--approval")?,
                approved_digest: digest,
            })
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let activated =
        book.activate_external_evidence_policy(ExternalEvidencePolicyActivationRequest {
            record: record.clone(),
            proposal,
            capability,
            approvals,
        })??;
    ctx.out.at_book(&book)?;
    let policy_hex = hex(&activated.policy_digest);
    let entry_hex = format!("{:032x}", activated.control_entry.0);
    ctx.out.event(
        "external_evidence_policy_activated",
        vec![
            ("generation", Json::Int(i128::from(activated.generation))),
            ("mode", s(activated.mode.as_str())),
            ("accepted_by", s(format!("{:032x}", activated.accepted_by.0))),
            ("authority_document", s(hex(&record.authority_document.0))),
            ("policy_digest", s(&policy_hex)),
            ("control_entry", s(&entry_hex)),
            ("recorded_at", Json::Int(i128::from(activated.recorded_at.0))),
            (
                "security_policy_epoch",
                Json::Int(i128::from(activated.security_policy_epoch)),
            ),
            ("already_recorded", Json::Bool(activated.already_recorded)),
        ],
        &format!(
            "External evidence policy generation {} ({}, policy {policy_hex}) {} at sequence {} (entry {entry_hex}).",
            activated.generation,
            activated.mode.as_str(),
            if activated.already_recorded {
                "already recorded"
            } else {
                "activated"
            },
            activated.recorded_at.0,
        ),
    );
    Ok(())
}

/// `fa document external-policy-show [--as-known-at HEAD|<seq>]`:
/// Doctrine-8 capability-admitted read of the active book-level
/// `ExternalEvidencePolicy` (defaults to `RetainCanonicalBytes` when absent).
pub(super) fn external_policy_show(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "document external-policy-show takes no positional arguments beyond `external-policy-show`",
            SHOW_EXAMPLE,
        ));
    }
    reject_flags(
        args,
        &[
            "--mode",
            "--authority",
            "--reason",
            "--date",
            "--key",
            "--description",
            "--plan",
            "--plan-out",
            "--approval",
            "--dry-run",
            "--store",
            "--doc-commit",
            "--size",
            "--out",
        ],
        SHOW_EXAMPLE,
    )?;
    if args.flag_all("--as-known-at").len() > 1 {
        return Err(usage("only one --as-known-at", SHOW_EXAMPLE));
    }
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
    let capability = ctx.capability(args, &["read"])?;
    let book = ctx
        .books
        .open_admitted_unstamped(args, |book| admit_policy_read(book, &capability, known_at))?;
    let active = match known_at {
        Some(seq) => book.external_evidence_policy_at(&capability, seq)??,
        None => book.external_evidence_policy(&capability)??,
    };
    match known_at {
        Some(seq) => ctx.out.at_prefix(&book, seq),
        None => ctx.out.at_book(&book)?,
    }
    match active {
        None => {
            ctx.out.event(
                "external_evidence_policy_detail",
                vec![
                    ("found", Json::Bool(false)),
                    (
                        "effective_mode",
                        s(ExternalEvidenceMode::RetainCanonicalBytes.as_str()),
                    ),
                    ("generation", Json::Null),
                    ("mode", Json::Null),
                    ("accepted_by", Json::Null),
                    ("authority_document", Json::Null),
                    ("justification", Json::Null),
                    ("policy_digest", Json::Null),
                    ("control_entry", Json::Null),
                    ("recorded_at", Json::Null),
                ],
                "No attested external evidence policy is recorded at this coordinate; effective mode is RetainCanonicalBytes (FA-INV-05 default).",
            );
        }
        Some(policy) => {
            let policy_hex = hex(&policy.policy_digest);
            let entry_hex = format!("{:032x}", policy.control_entry.0);
            ctx.out.event(
                "external_evidence_policy_detail",
                vec![
                    ("found", Json::Bool(true)),
                    ("effective_mode", s(policy.record.mode.as_str())),
                    ("generation", Json::Int(i128::from(policy.record.generation))),
                    ("mode", s(policy.record.mode.as_str())),
                    (
                        "accepted_by",
                        s(format!("{:032x}", policy.record.accepted_by.0)),
                    ),
                    (
                        "authority_document",
                        s(hex(&policy.record.authority_document.0)),
                    ),
                    ("justification", s(&policy.record.justification)),
                    ("policy_digest", s(&policy_hex)),
                    ("control_entry", s(&entry_hex)),
                    ("recorded_at", Json::Int(i128::from(policy.recorded_at.0))),
                ],
                &format!(
                    "External evidence policy generation {} ({}, policy {policy_hex}, recorded at {}).",
                    policy.record.generation,
                    policy.record.mode.as_str(),
                    policy.recorded_at.0,
                ),
            );
        }
    }
    Ok(())
}

/// `fa document add-by-reference (<file|-> | --doc-commit <64-hex> --size <bytes>)`:
/// record an external document commitment/locator reference without storing its
/// bytes in the book's local blob store. Refused (`FA-REF-212`, exit 3) unless
/// an attested `ByReferenceOnly` policy is active in the book.
pub(super) fn add_by_reference(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() > 3 {
        return Err(usage(
            "document add-by-reference takes at most one file path (or --doc-commit and --size)",
            ADD_BY_REF_EXAMPLE,
        ));
    }
    reject_flags(
        args,
        &[
            "--mode",
            "--authority",
            "--reason",
            "--plan",
            "--plan-out",
            "--approval",
            "--dry-run",
            "--as-known-at",
            "--out",
        ],
        ADD_BY_REF_EXAMPLE,
    )?;
    for flag in [
        "--store",
        "--doc-commit",
        "--size",
        "--kind",
        "--mime",
        "--grade",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(format!("only one {flag}"), ADD_BY_REF_EXAMPLE));
        }
    }
    let file_arg = args.positional.get(2).map(String::as_str);
    let commit_arg = args.flag("--doc-commit");
    let size_arg = args.flag("--size");
    match (file_arg, commit_arg, size_arg) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
            return Err(usage(
                "supply either a file path to hash locally or --doc-commit with --size, not both",
                ADD_BY_REF_EXAMPLE,
            ));
        }
        (None, None, None) | (None, Some(_), None) | (None, None, Some(_)) => {
            return Err(usage(
                "document add-by-reference requires either <file|-> or both --doc-commit and --size",
                ADD_BY_REF_EXAMPLE,
            ));
        }
        _ => {}
    }

    let ev_policy = policy()?;
    let kind_name = args.flag("--kind").unwrap_or("Other");
    let kind = ev_policy.kind_by_name(kind_name).ok_or_else(|| {
        let names: Vec<&str> = ev_policy.kinds.iter().map(|k| k.name.as_str()).collect();
        named("document kind", kind_name, &names)
    })?;
    let grade = match args.flag("--grade") {
        Some(grade_name) => ev_policy.grade_by_name(grade_name).ok_or_else(|| {
            let names: Vec<&str> = ev_policy.grades.iter().map(|g| g.name.as_str()).collect();
            named("provenance grade", grade_name, &names)
        })?,
        None => ev_policy
            .grade_by_name("AgentUpload")
            .ok_or_else(|| Fail::Internal("missing AgentUpload grade".into()))?,
    };
    let mime = args.flag("--mime").unwrap_or("application/octet-stream");
    crate::intake_provenance::check_mime(&ev_policy, mime)?;
    let store = parse_store(args.flag("--store"))?;

    let explicit_commit_and_size = match (commit_arg, size_arg) {
        (Some(c), Some(sz)) => {
            let doc_commit = hex32(c, "--doc-commit")?;
            if sz.is_empty() || !sz.bytes().all(|b| b.is_ascii_digit()) {
                return Err(usage(
                    "--size must be a positive byte count",
                    ADD_BY_REF_EXAMPLE,
                ));
            }
            let size =
                sz.parse::<u64>().ok().filter(|n| *n > 0).ok_or_else(|| {
                    usage("--size must be a positive byte count", ADD_BY_REF_EXAMPLE)
                })?;
            Some((doc_commit, size))
        }
        _ => None,
    };

    let retrieved_by = ctx.principal(args);
    let authority = ctx.authority().cloned();
    let mut book = ctx.books.open_admitted(args, |book| {
        if let Some(authority) = &authority {
            book.preflight_intake(authority.capability(), fa::IntakeAction::Upload)??;
        }
        Ok(())
    })?;

    let reference = if let Some((doc_commit, size)) = explicit_commit_and_size {
        ExternalDocumentReference {
            book_id: book.context().book_id,
            kind: kind.tag,
            mime: mime.to_string(),
            size,
            doc_commit,
            grade: grade.tag,
            retrieved_by,
            store,
        }
    } else {
        let path = file_arg.ok_or_else(|| {
            usage(
                "document add-by-reference requires either <file|-> or both --doc-commit and --size",
                ADD_BY_REF_EXAMPLE,
            )
        })?;
        let bytes = crate::intake::read_document(&ctx.files, path)?;
        let doc = Document {
            book_id: book.context().book_id,
            kind: kind.tag,
            mime: mime.to_string(),
            grade: grade.tag,
            retrieved_by,
            bytes,
        };
        ExternalDocumentReference::from_document(&doc, store)
    };

    let added = book.add_document_by_reference(&reference)??;
    ctx.out.at_book(&book)?;
    let kind_out = ev_policy
        .kind_by_tag(added.kind)
        .map_or_else(|| added.kind.to_string(), |k| k.name.clone());
    let grade_out = ev_policy
        .grade_by_tag(added.grade)
        .map_or_else(|| added.grade.to_string(), |g| g.name.clone());
    let oid = hex(&added.oid.0);
    let commit = hex(&added.doc_commit);
    let is_self_sourced = self_sourced(&ev_policy, added.grade);
    ctx.out.event(
        "document",
        vec![
            ("oid", s(&oid)),
            ("doc_commit", s(&commit)),
            ("kind", s(&kind_out)),
            ("grade", s(&grade_out)),
            ("self_sourced", Json::Bool(is_self_sourced)),
            ("size", Json::Int(i128::from(added.size))),
            ("recorded_at", Json::Int(i128::from(added.recorded_at.0))),
            ("already_recorded", Json::Bool(added.already_recorded)),
            (
                "evidence",
                obj(vec![
                    ("document_oid", s(&oid)),
                    ("doc_commit", s(&commit)),
                    ("role", s(DEFAULT_ROLE)),
                ]),
            ),
        ],
        &format!(
            "{} external by-reference document {oid} ({kind_out}, {grade_out}{}, {} bytes, store {store}) at {}; dependent certificates downgrade to VerifiableIfArtifactsSupplied.",
            if added.already_recorded {
                "already recorded:"
            } else {
                "recorded"
            },
            if is_self_sourced { ", self-sourced" } else { "" },
            added.size,
            added.recorded_at.0
        ),
    );
    Ok(())
}
