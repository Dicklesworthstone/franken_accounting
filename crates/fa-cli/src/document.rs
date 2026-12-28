//! `fa document add` and the intent's evidence citations (plan §9.1–§9.2,
//! bead fa-lp6): the CLI half of Docket intake.
//!
//! A document is recorded once, content-addressed; the `document` event
//! prints the citation an intent carries. An intent cites documents in its
//! `evidence` list — an oid string, or `{document_oid, doc_commit?, role?}` —
//! and `--evidence <oid>` (repeatable) appends citations. The kernel, not the
//! CLI, decides whether a citation names a held document under its exact
//! commitment and whether the class's minimum is met.

use std::io::Read;

mod external_policy;

use crate::json::{Json, obj, s};
use fa::{BookError, PostIntent};
use fa_journal::custody::CustodyBody;
use fa_journal::evidence::{
    ConnectorTranscriptProof, Document, DocumentProvenanceProof, SignedConnectorTranscriptProof,
    ThirdPartySignatureProof, connector_transcript_digest, connector_transcript_signature_message,
    doc_commit, document_signature_message, document_vid, self_sourced,
};
use fa_journal::redaction::{DocumentRead, ViewChunk};
use fa_model::{
    ApprovalRef, EntryPayload, Erasable, EvidenceRef, Oid, Reader, Writer, account_vid,
    principal_vid,
};
use fa_registry::evidence_policy::EvidencePolicy;
use fa_registry::reason_codes::ReasonCodes;
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::args::{Args, nearest};
use crate::cli::{
    ASSERT_OVER_REVIEW, Ctx, Fail, Files, NewOutputFile, Out, Stdin, build_proposal_from_intent,
    check_similar_entries, check_similar_to_review, commit_plan_command, duplicate_reason, hex,
    parse_json, read_plan_bytes, restore_post_review, review_capability, unhandled, usage,
    write_post_plan,
};
use crate::proof::write_new;

const MANUAL_INTENT_EXAMPLE: &str = "fa document attest manual --intent <entry.json> --reason <name|code> --statement <text> --plan-out <new file> --json, then fa commit --plan <that file>; a caller that can write no file seals the entry with fa post --intent <entry.json> --review-only and passes its bytes and digest to --review and --digest";

const MANUAL_REVIEW_EXAMPLE: &str = "fa document attest manual --review <file|hex|-> --digest <review_digest> --reason <name|code> --statement <text> --json";

const ADD_EXAMPLE: &str = "fa document add invoice.pdf --kind Invoice --mime application/pdf --grade HumanUpload --book <dir> --json";
const SIGNED_CONNECTOR_EXAMPLE: &str = "fa document add <file> --kind <Kind> --connector <name>:<version> --transcript <text> --signer-key <64-hex>@<party> --account <code> --sequence <n> --retrieved-at <RFC 3339 time> --signature <128-hex>";
const EVIDENCE_EXAMPLE: &str = r#""evidence": ["<document oid hex>"] or [{"document_oid": "<hex>", "doc_commit": "<hex>", "role": "Source"}], or --evidence <oid>"#;
/// The role a bare oid citation takes.
const DEFAULT_ROLE: &str = "Source";
const HOLD_PLAN_DOMAIN: &[u8; 20] = b"fa:hold-release-plan";
const HOLD_PLAN_VERSION: u16 = 1;
const RETENTION_PLAN_DOMAIN: &[u8; 20] = b"fa:retention-plan:v1";
const RETENTION_PLAN_VERSION: u16 = 1;

fn policy() -> Result<EvidencePolicy, Fail> {
    EvidencePolicy::embedded()
        .map_err(|e| Fail::Internal(format!("the embedded evidence policy: {e}")))
}

pub(crate) fn hex32(text: &str, what: &str) -> Result<[u8; 32], Fail> {
    let text = text.strip_prefix("D:").unwrap_or(text);
    let bad = || {
        usage(
            format!("{what}: `{text}` is not 64 hex digits"),
            "copy the value `fa document add --json` printed",
        )
    };
    if text.len() != 64 || !text.is_ascii() {
        return Err(bad());
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(out)
}

fn parse_vid_arg(text: &str, what: &str) -> Result<VId, Fail> {
    let text = text
        .strip_prefix("E:")
        .or_else(|| text.strip_prefix("H:"))
        .or_else(|| text.strip_prefix("A:"))
        .unwrap_or(text);
    if text.len() != 32 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(usage(
            format!("{what}: `{text}` is not a 32-hex vid"),
            "pass a 32-hex vertex id",
        ));
    }
    u128::from_str_radix(text, 16).map(VId).map_err(|_| {
        usage(
            format!("{what}: `{text}` is not a 32-hex vid"),
            "pass a 32-hex vertex id",
        )
    })
}

fn parse_subject_vid(text: &str, what: &str) -> Result<VId, Fail> {
    let stripped = text.strip_prefix("D:").unwrap_or(text);
    if stripped.len() == 64 && stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
        let oid = Oid(hex32(stripped, what)?);
        return Ok(document_vid(&oid));
    }
    parse_vid_arg(text, what)
}

fn parse_principal_or_vid(text: &str) -> VId {
    if text.len() == 32
        && text.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(raw) = u128::from_str_radix(text, 16)
    {
        return VId(raw);
    }
    principal_vid(text)
}

/// A citation's role as written: a registered name, or its integer tag.
enum Role {
    Name(String),
    Tag(i128),
}

fn role_list(policy: &EvidencePolicy) -> String {
    let roles: Vec<String> = policy
        .roles
        .iter()
        .map(|r| format!("{} ({})", r.name, r.tag))
        .collect();
    format!("role: one of {}", roles.join(", "))
}

fn named(what: &str, given: &str, names: &[&str]) -> Fail {
    usage(
        format!("unknown {what} `{given}`"),
        match nearest(given, names) {
            Some(n) => format!("did you mean `{n}`? ({})", names.join(", ")),
            None => format!("one of: {}", names.join(", ")),
        },
    )
}

/// `fa document <add|read|redact|disclose|custody|erase|hold|retention|attest|attach|extract|import|list|show> ...`.
pub(crate) fn document_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    // Dispatch has already refused a subcommand verbs.toml does not register.
    match args.positional.get(1).map(String::as_str) {
        Some("add") => add(ctx, args),
        Some("read") => read_doc(ctx, args),
        Some("redact") => redact_doc(ctx, args),
        Some("disclose") => disclose_doc(ctx, args),
        Some("custody") => custody_doc(ctx, args),
        Some("erase") => erase_doc(ctx, args),
        Some("hold") => hold_doc(ctx, args),
        Some("retention") => retention_doc(ctx, args),
        Some("external-policy-set") => external_policy::external_policy_set(ctx, args),
        Some("external-policy-show") => external_policy::external_policy_show(ctx, args),
        Some("add-by-reference") => external_policy::add_by_reference(ctx, args),
        Some("attest") => attest_doc(ctx, args),
        Some("attach") => attach_doc(ctx, args),
        Some("extract") => extract_doc(ctx, args),
        Some("import") => import_doc(ctx, args),
        Some("list") => list_docs(ctx, args),
        Some("show") => show_doc(ctx, args),
        None => Err(usage("`fa document` needs a subcommand", ADD_EXAMPLE)),
        other => Err(unhandled("document", other)),
    }
}

/// `fa document list [--kind <Kind>] [--as-known-at]`: the documents the
/// book holds, as public metadata (plan §9.6: kind, media type, grade, size
/// and commitment stay visible; the bytes need `fa document read`).
fn list_docs(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "document list takes no argument",
            "fa document list [--kind BankStatement] --json",
        ));
    }
    let policy = policy()?;
    let kind = match args.flag("--kind") {
        Some(name) => Some(
            policy
                .kind_by_name(name)
                .ok_or_else(|| {
                    let names: Vec<&str> = policy.kinds.iter().map(|k| k.name.as_str()).collect();
                    named("document kind", name, &names)
                })?
                .tag,
        ),
        None => None,
    };
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let mut requested = None;
    let out = &ctx.out;
    let book = ctx.books.open_admitted_unstamped(args, |book| {
        crate::rea::admit_read(book, who, &cap)?;
        let (at, _) = crate::cli::known_at_flag(args, book, out, &cap)?;
        if let Some(seq) = at
            && let crate::cli::RecordedSeqCheck::BeyondHead(head) =
                crate::cli::check_recorded_seq_not_future(book, &cap, seq)?
        {
            let msg = match head {
                Some(head) => format!("known-at sequence {} is beyond book head {}", seq.0, head.0),
                None => format!("known-at sequence {} is beyond book head", seq.0),
            };
            return Err(Fail::Book(fa::BookError::Registers(
                fa_registers::RegisterError::InvalidSelection(msg),
            )));
        }
        requested = Some(at);
        Ok(())
    })?;
    let known_at = requested.flatten();
    let at = match known_at {
        Some(seq) => seq,
        None => book.head(&cap)??,
    };
    ctx.out.at_prefix(&book, at);
    let documents: Vec<_> = book
        .documents(&cap, known_at)??
        .into_iter()
        .filter(|d| kind.is_none_or(|k| d.kind == k))
        .collect();
    let rows: Vec<Json> = documents
        .iter()
        .map(|d| obj(summary_fields(&policy, d)))
        .collect();
    let human: Vec<String> = documents
        .iter()
        .map(|d| format!("{} {:>8} bytes  {}", hex(&d.oid.0), d.size, d.mime))
        .collect();
    ctx.out.at_prefix(&book, at);
    ctx.out.event(
        "documents",
        vec![
            ("kind", args.flag("--kind").map_or(Json::Null, s)),
            ("count", Json::Int(rows.len() as i128)),
            ("documents", Json::Arr(rows)),
        ],
        &human.join("\n"),
    );
    Ok(())
}

/// One held document's public metadata, as `document list` and `document
/// show` report it.
fn summary_fields(
    policy: &EvidencePolicy,
    d: &fa_journal::evidence::DocumentSummary,
) -> Vec<(&'static str, Json)> {
    vec![
        ("oid", s(hex(&d.oid.0))),
        (
            "kind",
            s(policy
                .kind_by_tag(d.kind)
                .map_or_else(|| d.kind.to_string(), |k| k.name.clone())),
        ),
        ("mime", s(&d.mime)),
        (
            "grade",
            s(policy
                .grade_by_tag(d.grade)
                .map_or_else(|| d.grade.to_string(), |g| g.name.clone())),
        ),
        ("size", Json::Int(i128::from(d.size))),
        ("doc_commit", s(hex(&d.doc_commit))),
        ("recorded_at", Json::Int(i128::from(d.recorded_at.0))),
    ]
}

/// `fa document show <oid>` (plan §15.3 `fa doc show`, §13.2): one held
/// document as the book records it at the head. Its public metadata (as
/// `document list` gives it), its custody chain, the legal holds active on
/// it, and its Bates range in every matter that produced it. Never the
/// bytes: `fa document read` needs read for those.
fn show_doc(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const FIX: &str = "fa document show <oid> --book <dir> --json";
    let [_, _, oid_text] = args.positional.as_slice() else {
        return Err(usage("`fa document show` takes one document oid", FIX));
    };
    let oid = Oid(hex32(
        oid_text.strip_prefix("D:").unwrap_or(oid_text),
        "document oid",
    )?);
    // Show reads the document at the head and takes none of the document
    // verb's own flags: each is refused, never ignored (--as-known-at, say,
    // which `fa document list` honours).
    let verb_flags = fa_verbs::registry()
        .ok()
        .and_then(|reg| reg.verb("document"))
        .map(|verb| verb.flags.clone())
        .unwrap_or_default();
    if let Some(flag) = verb_flags
        .iter()
        .find(|flag| !args.flag_all(flag.as_str()).is_empty())
    {
        return Err(usage(
            format!("`fa document show` reads the document at the head and takes no {flag}"),
            "fa document show <oid> --json, or fa document list --as-known-at <seq> --json for the documents held then",
        ));
    }
    let policy = policy()?;
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let book = ctx
        .books
        .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
    let summary = held_document(&book, &cap, &oid)?;
    let custody = custody_events(&book.custody_chain(&cap, &oid)??)?;
    let holds = book.legal_holds_on(&cap, document_vid(&oid))??;
    let bates = book.document_bates_ranges(&cap, &oid)??;
    ctx.out.at_book(&book)?;
    let oid_hex = hex(&oid.0);
    let human = format!(
        "document {oid_hex}: {} bytes {} · {} custody event(s) · {} active legal hold(s) · produced in {} matter(s){}",
        summary.size,
        summary.mime,
        custody.len(),
        holds.len(),
        bates.len(),
        bates
            .iter()
            .map(|(p, r)| format!(
                "\n  {}: {}..={}",
                p.matter,
                p.label(r.range.start),
                p.label(r.range.end)
            ))
            .collect::<String>()
    );
    let mut fields = summary_fields(&policy, &summary);
    fields.extend([
        ("custody", Json::Arr(custody)),
        (
            "holds",
            Json::Arr(holds.iter().map(|v| s(format!("{:032x}", v.0))).collect()),
        ),
        (
            "bates",
            Json::Arr(
                bates
                    .iter()
                    .map(|(p, r)| crate::production::range_json(p, r, true))
                    .collect(),
            ),
        ),
    ]);
    ctx.out.event("document_shown", fields, &human);
    Ok(())
}

fn hex64(text: &str, what: &str) -> Result<[u8; 64], Fail> {
    let bad = || {
        usage(
            format!("{what}: `{text}` is not 128 hex digits"),
            "supply a 64-byte RFC 8032 Ed25519 signature encoded as 128 lowercase hex digits",
        )
    };
    if text.len() != 128 || !text.is_ascii() {
        return Err(bad());
    }
    let mut out = [0u8; 64];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(out)
}

fn parse_connector_spec(text: &str) -> Result<(String, String), Fail> {
    let Some((name, version)) = text.split_once(':') else {
        return Err(usage(
            format!("--connector `{text}` must be `<name>:<version>` (e.g. `fa-import:1`)"),
            "pass a registered connector from intake_sources.toml as `<name>:<version>`",
        ));
    };
    if name.is_empty() || version.is_empty() || version.contains(':') {
        return Err(usage(
            format!(
                "--connector `{text}` must be `<name>:<version>` with non-empty name and version"
            ),
            "pass a registered connector from intake_sources.toml as `<name>:<version>`",
        ));
    }
    Ok((name.to_string(), version.to_string()))
}

fn parse_signer_key_spec(text: &str) -> Result<([u8; 32], Option<String>), Fail> {
    if let Some((pk_hex, party)) = text.split_once('@') {
        let public_key = hex32(pk_hex, "--signer-key")?;
        if party.is_empty() || party.trim() != party {
            return Err(usage(
                format!("--signer-key `{text}` requires a trimmed non-empty party after `@`"),
                "pass --signer-key <64-hex>@<party> matching the enrolled anchor",
            ));
        }
        Ok((public_key, Some(party.to_string())))
    } else {
        Ok((hex32(text, "--signer-key")?, None))
    }
}

/// What a connector signs about its retrieval besides the transcript
/// (fa-r8zg.25).
struct ConnectorClaim {
    public_key: [u8; 32],
    party: String,
    account_code: String,
    sequence: u64,
    retrieved_at_unix_secs: i64,
}

fn parse_connector_claim(
    args: &Args,
    signer: Option<&([u8; 32], Option<String>)>,
) -> Result<ConnectorClaim, Fail> {
    let Some((public_key, Some(party))) = signer else {
        return Err(usage(
            "a signed connector transcript needs --signer-key <64-hex>@<party>",
            SIGNED_CONNECTOR_EXAMPLE,
        ));
    };
    let account_code = args.require("--account", "<the account code this document covers>")?;
    let raw = args.require("--sequence", "<the connector's next unused number, from 1>")?;
    let sequence = raw.parse::<u64>().ok().filter(|n| *n > 0).ok_or_else(|| {
        usage(
            format!("--sequence `{raw}` is not a positive integer"),
            SIGNED_CONNECTOR_EXAMPLE,
        )
    })?;
    let raw = args.require(
        "--retrieved-at",
        "<RFC 3339 time, e.g. 2026-03-31T18:00:00Z>",
    )?;
    let retrieved_at = fa_time::UtcInstant::parse(raw).map_err(|error| {
        usage(
            format!("--retrieved-at `{raw}`: {error}"),
            SIGNED_CONNECTOR_EXAMPLE,
        )
    })?;
    // The signature binds whole seconds: a fraction is refused, not dropped.
    let retrieved_at_unix_secs = Some(retrieved_at.unix_ns())
        .filter(|ns| ns % 1_000_000_000 == 0)
        .and_then(|ns| i64::try_from(ns / 1_000_000_000).ok())
        .ok_or_else(|| {
            usage(
                format!("--retrieved-at `{raw}` must be a whole second"),
                SIGNED_CONNECTOR_EXAMPLE,
            )
        })?;
    Ok(ConnectorClaim {
        public_key: *public_key,
        party: party.clone(),
        account_code: account_code.to_string(),
        sequence,
        retrieved_at_unix_secs,
    })
}

fn add(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    let path = args.positional.get(2).ok_or_else(|| {
        usage(
            "`fa document add` needs a file (or - for stdin)",
            ADD_EXAMPLE,
        )
    })?;
    let signer_key_arg = args.flag("--signer-key");
    let signature_arg = args.flag("--signature");
    let connector_arg = args.flag("--connector");
    let transcript_arg = args.flag("--transcript");
    let digest_arg = args.flag("--digest");

    let has_sig_proof = signer_key_arg.is_some() || signature_arg.is_some();
    let has_conn_proof =
        connector_arg.is_some() || transcript_arg.is_some() || digest_arg.is_some();
    let signed_connector = has_sig_proof && has_conn_proof;
    if !signed_connector
        && let Some(flag) = ["--account", "--sequence", "--retrieved-at"]
            .into_iter()
            .find(|flag| args.flag(flag).is_some())
    {
        return Err(usage(
            format!("{flag} belongs to a signed connector transcript"),
            SIGNED_CONNECTOR_EXAMPLE,
        ));
    }
    if has_conn_proof && (connector_arg.is_none() || transcript_arg.is_none()) {
        return Err(usage(
            "--connector and --transcript must be supplied together for Connector provenance",
            "pass --connector <name>:<version> --transcript <canonical-transcript>",
        ));
    }
    let parsed_signer_key = signer_key_arg.map(parse_signer_key_spec).transpose()?;
    let parsed_signature = signature_arg
        .map(|sig| hex64(sig, "--signature"))
        .transpose()?;
    let parsed_connector = connector_arg.map(parse_connector_spec).transpose()?;
    let parsed_digest = digest_arg.map(|d| hex32(d, "--digest")).transpose()?;
    let connector_claim = if signed_connector {
        Some(parse_connector_claim(args, parsed_signer_key.as_ref())?)
    } else {
        None
    };

    let policy = policy()?;
    let kind_name = args.flag("--kind").unwrap_or("Other");
    let kind = policy.kind_by_name(kind_name).ok_or_else(|| {
        let names: Vec<&str> = policy.kinds.iter().map(|k| k.name.as_str()).collect();
        named("document kind", kind_name, &names)
    })?;
    let explicit_grade = match args.flag("--grade") {
        Some(grade_name) => Some(policy.grade_by_name(grade_name).ok_or_else(|| {
            let names: Vec<&str> = policy.grades.iter().map(|g| g.name.as_str()).collect();
            named("provenance grade", grade_name, &names)
        })?),
        None => None,
    };
    let mime = args.flag("--mime").unwrap_or("application/octet-stream");
    let retrieved_by = ctx.principal(args);
    let authority = ctx.authority().cloned();
    let mut book = ctx.books.open_admitted(args, |book| {
        if let Some(authority) = &authority {
            book.preflight_intake(authority.capability(), fa::IntakeAction::Upload)??;
        }
        Ok(())
    })?;
    crate::intake_provenance::check_mime(&policy, mime)?;
    let bytes = crate::intake::read_document(&ctx.files, path)?;
    let proof = if let Some((connector_name, connector_version)) = parsed_connector {
        let transcript = transcript_arg.unwrap_or_default().as_bytes().to_vec();
        let book_id = book.context().book_id;
        let commit = doc_commit(kind.tag, &bytes);
        let computed = connector_transcript_digest(
            book_id,
            &connector_name,
            &connector_version,
            &commit,
            &transcript,
        );
        let transcript_digest = parsed_digest.unwrap_or(computed);
        Some(match connector_claim {
            None => DocumentProvenanceProof::Connector(ConnectorTranscriptProof {
                connector_name,
                connector_version,
                transcript,
                transcript_digest,
            }),
            Some(claim) => {
                let Some(signature) = parsed_signature else {
                    let message = connector_transcript_signature_message(
                        book_id,
                        &connector_name,
                        &connector_version,
                        kind.tag,
                        &claim.party,
                        &claim.account_code,
                        &commit,
                        &computed,
                        claim.retrieved_at_unix_secs,
                        claim.sequence,
                    );
                    return Err(usage(
                        format!(
                            "a signed connector transcript needs --signature <128-hex> over fa:connector-transcript-signature:v1 (doc_commit={}, transcript_digest={}, message_hex={})",
                            hex(&commit),
                            hex(&computed),
                            hex(&message)
                        ),
                        "have the connector sign the displayed message bytes with its enrolled Ed25519 key, then repeat this command with --signature <128-hex>",
                    ));
                };
                DocumentProvenanceProof::SignedConnector(SignedConnectorTranscriptProof {
                    connector_name,
                    connector_version,
                    public_key: claim.public_key,
                    transcript,
                    transcript_digest,
                    retrieval_time_unix_secs: claim.retrieved_at_unix_secs,
                    connector_sequence: claim.sequence,
                    party: claim.party,
                    account_code: claim.account_code,
                    signature,
                })
            }
        })
    } else if has_sig_proof {
        let Some((public_key, signer_party)) = parsed_signer_key else {
            return Err(usage(
                "--signature requires --signer-key <64-hex>[@<party>]",
                "pass both --signer-key <64-hex>@<party> and --signature <128-hex>",
            ));
        };
        let Some(signature) = parsed_signature else {
            let commit = doc_commit(kind.tag, &bytes);
            let msg = document_signature_message(book.context().book_id, &commit);
            return Err(usage(
                format!(
                    "--signer-key requires --signature <128-hex> over fa:document-signature:v1 (doc_commit={}, message_hex={})",
                    hex(&commit),
                    hex(&msg)
                ),
                "sign the displayed message bytes with the TrustAnchorSet document_signer Ed25519 key and pass --signer-key <64-hex>@<party> --signature <128-hex>",
            ));
        };
        Some(DocumentProvenanceProof::ThirdPartySigned(
            ThirdPartySignatureProof {
                public_key,
                signature,
                signer_party,
            },
        ))
    } else {
        None
    };

    let added = if let Some(proof) = proof {
        let cap = match &authority {
            Some(auth) => auth.capability().clone(),
            None => fa_policy::Capability::embedded(retrieved_by, &["post"])
                .map_err(|e| Fail::Internal(format!("owner upload capability: {e}")))?,
        };
        book.upload_verified_document(
            &cap,
            fa_journal::UploadRequest {
                kind: kind.tag,
                mime: mime.to_string(),
                bytes,
                asserted_grade: explicit_grade.map(|g| g.tag),
            },
            &proof,
        )??
    } else if let Some(authority) = &authority {
        book.upload_document(
            authority.capability(),
            fa_journal::UploadRequest {
                kind: kind.tag,
                mime: mime.to_string(),
                bytes,
                asserted_grade: explicit_grade.map(|g| g.tag),
            },
        )??
    } else {
        // An agent is the primary operator: absent a declaration, the honest
        // default is the self-sourced grade, never a human's.
        let grade = match explicit_grade {
            Some(g) => g,
            None => policy
                .grade_by_name("AgentUpload")
                .ok_or_else(|| Fail::Internal("missing AgentUpload grade".into()))?,
        };
        let doc = Document {
            book_id: book.context().book_id,
            kind: kind.tag,
            mime: mime.to_string(),
            grade: grade.tag,
            retrieved_by,
            bytes,
        };
        book.add_document(&doc)??
    };
    out.at_book(&book)?;
    // On a repeat intake the book's record stands: report its kind and grade.
    let kind_out = policy
        .kind_by_tag(added.kind)
        .map_or_else(|| added.kind.to_string(), |k| k.name.clone());
    let grade_out = policy
        .grade_by_tag(added.grade)
        .map_or_else(|| added.grade.to_string(), |g| g.name.clone());
    let oid = hex(&added.oid.0);
    let commit = hex(&added.doc_commit);
    let self_sourced = self_sourced(&policy, added.grade);
    out.event(
        "document",
        vec![
            ("oid", s(&oid)),
            ("doc_commit", s(&commit)),
            ("kind", s(&kind_out)),
            ("grade", s(&grade_out)),
            ("self_sourced", Json::Bool(self_sourced)),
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
            "{} document {oid} ({kind_out}, {grade_out}{}, {} bytes) at {}; cite it with --evidence {oid}",
            if added.already_recorded {
                "already recorded:"
            } else {
                "recorded"
            },
            if self_sourced { ", self-sourced" } else { "" },
            added.size,
            added.recorded_at.0
        ),
    );
    Ok(())
}

/// The intent's `evidence` list plus every `--evidence <oid>`, as the sorted,
/// duplicate-free citations the payload requires. A citation without
/// `doc_commit` (absent or null) takes the commitment of the document the
/// book holds at that oid; an oid the book does not hold is passed through
/// for the kernel to refuse with its own code. A `role` is a registered
/// role name or its integer tag (the form `fa explain` prints), so a copied
/// citation keeps its role; any other value is a usage error, never a
/// silent substitution (review D3).
pub(crate) fn parse_evidence(
    intent: &Json,
    args: &Args,
    book: &mut fa::book::Book,
) -> Result<Vec<EvidenceRef>, Fail> {
    let policy = policy()?;
    let mut cited: Vec<(String, Option<String>, Role)> = Vec::new();
    if let Some(list) = intent.get("evidence") {
        let items = list
            .as_arr()
            .ok_or_else(|| usage("`evidence` must be a list", EVIDENCE_EXAMPLE))?;
        for (i, item) in items.iter().enumerate() {
            match item {
                Json::Str(oid) => cited.push((oid.clone(), None, Role::Name(DEFAULT_ROLE.into()))),
                Json::Obj(_) => {
                    crate::fx::strict_object(
                        item,
                        &["document_oid", "doc_commit", "role"],
                        &format!("evidence[{i}]"),
                        EVIDENCE_EXAMPLE,
                    )?;
                    let oid = item
                        .get("document_oid")
                        .and_then(Json::as_str)
                        .ok_or_else(|| {
                            usage(
                                format!("evidence[{i}]: `document_oid` must be a string"),
                                EVIDENCE_EXAMPLE,
                            )
                        })?;
                    let commit = match item.get("doc_commit") {
                        None | Some(Json::Null) => None,
                        Some(Json::Str(h)) => Some(h.clone()),
                        Some(_) => {
                            return Err(usage(
                                format!("evidence[{i}]: `doc_commit` must be a hex string"),
                                EVIDENCE_EXAMPLE,
                            ));
                        }
                    };
                    let role = match item.get("role") {
                        None | Some(Json::Null) => Role::Name(DEFAULT_ROLE.into()),
                        Some(Json::Str(name)) => Role::Name(name.clone()),
                        Some(Json::Int(tag)) => Role::Tag(*tag),
                        Some(_) => {
                            return Err(usage(
                                format!("evidence[{i}]: `role` must be a role name or its tag"),
                                role_list(&policy),
                            ));
                        }
                    };
                    cited.push((oid.to_string(), commit, role));
                }
                _ => {
                    return Err(usage(
                        format!("evidence[{i}] is neither an oid string nor a citation object"),
                        EVIDENCE_EXAMPLE,
                    ));
                }
            }
        }
    }
    for raw in args.flag_all("--evidence") {
        let (oid, role) = evidence_flag(raw);
        cited.push((oid.to_string(), None, Role::Name(role.to_string())));
    }
    let mut refs = Vec::with_capacity(cited.len());
    for (oid_hex, commit_hex, role) in cited {
        let oid = Oid(hex32(&oid_hex, "evidence document_oid")?);
        let role = evidence_role(&policy, role)?;
        let doc_commit = match commit_hex {
            Some(h) => hex32(&h, "evidence doc_commit")?,
            None => book.document_commitment(&oid)?.unwrap_or([0u8; 32]),
        };
        refs.push(EvidenceRef {
            document_oid: oid,
            doc_commit,
            role,
        });
    }
    refs.sort_unstable();
    if refs.windows(2).any(|w| w[0] == w[1]) {
        return Err(duplicate_evidence());
    }
    Ok(refs)
}

fn evidence_flag(raw: &str) -> (&str, &str) {
    let stripped = raw.strip_prefix("D:").unwrap_or(raw);
    stripped.split_once(':').unwrap_or((stripped, DEFAULT_ROLE))
}

fn evidence_role(policy: &EvidencePolicy, role: Role) -> Result<u8, Fail> {
    let role = match role {
        Role::Name(name) => policy.role_by_name(&name).ok_or_else(|| {
            let names: Vec<&str> = policy.roles.iter().map(|r| r.name.as_str()).collect();
            named("evidence role", &name, &names)
        })?,
        Role::Tag(tag) => u8::try_from(tag)
            .ok()
            .and_then(|tag| policy.role_by_tag(tag))
            .ok_or_else(|| {
                usage(
                    format!("evidence role tag {tag} is not registered"),
                    role_list(policy),
                )
            })?,
    };
    Ok(role.tag)
}

fn duplicate_evidence() -> Fail {
    usage(
        "the same document is cited twice in the same role",
        "cite each document once per role",
    )
}

/// Validate shared flag syntax before an admitted open can record a bound
/// caller's AccessEvent. Commitments still come from `parse_evidence` after
/// current read admission, and the kernel authenticates them per attachment.
fn validate_attachment_citations(args: &Args) -> Result<(), Fail> {
    let policy = policy()?;
    let mut seen = std::collections::BTreeSet::new();
    for raw in args.flag_all("--evidence") {
        let (oid, role) = evidence_flag(raw);
        let oid = Oid(hex32(oid, "evidence document_oid")?);
        let role = evidence_role(&policy, Role::Name(role.to_string()))?;
        if !seen.insert((oid, role)) {
            return Err(duplicate_evidence());
        }
    }
    Ok(())
}

/// `fa document attach <entry> --evidence <oid>[:role]...` (plan §9.2
/// AttachEvidence; bead fa-81lu): documents that support a committed entry,
/// recorded after it as one SupplementalEvidence with SUPPLEMENTS and
/// EVIDENCED_BY edges. The entry and its own evidence list never change;
/// `fa explain evidence` lists the supplement. The same attachment again is
/// the recorded one.
fn attach_doc(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str =
        "fa document attach <entry-vid> --evidence <oid>[:role]... --book <dir> --json";
    let cited_count = args.flag_all("--evidence").len();
    let targets = if let Some(input) = args.flag("--entries") {
        if args.flag_all("--entries").len() != 1 || args.positional.len() != 2 {
            return Err(usage(
                "--entries occurs once and cannot be combined with a positional entry",
                ATTACHMENT_GROUP_EXAMPLE,
            ));
        }
        if input == "-"
            && matches!(&ctx.files.stdin, Stdin::Process)
            && let Some(capability) = ctx
                .authority()
                .map(|authority| authority.capability().clone())
        {
            // Process stdin is a host observation. Admit current authority
            // before reading it, without consuming the pending AccessEvent.
            // Inline/forwarded bytes remain caller data, and all syntax still
            // validates before the admitted open records any access or evidence.
            ctx.books.admit_current_before_input(args, &capability)?;
        }
        let targets = read_attachment_group(&ctx.files, input)?;
        if cited_count > fa_model::limits::MAX_EVIDENCE_PER_ENTRY
            || targets
                .len()
                .checked_mul(cited_count)
                .is_none_or(|total| total > MAX_ATTACHMENT_GROUP_CITATIONS)
        {
            return Err(usage(
                "attachment group exceeds 1024 citations per entry or 16384 total citations",
                ATTACHMENT_GROUP_EXAMPLE,
            ));
        }
        validate_attachment_citations(args)?;
        targets
    } else {
        let raw = args
            .positional
            .get(2)
            .ok_or_else(|| usage("`fa document attach` needs the entry's vid", EXAMPLE))?;
        if let Some(extra) = args.positional.get(3) {
            return Err(usage(format!("unexpected argument `{extra}`"), EXAMPLE));
        }
        vec![parse_vid_arg(raw, "entry")?]
    };
    if cited_count == 0 {
        return Err(usage(
            "name each supporting document with --evidence <oid>[:role]",
            EXAMPLE,
        ));
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "post"])?;
    let mut book = ctx
        .books
        .open_admitted(args, |book| admit_attachment(book, who, &capability))?;
    // A bound open records its ordinary AccessEvent after admission. That
    // publication may itself reach expiry: re-admit before metadata resolution.
    admit_attachment(&mut book, who, &capability)?;
    // Resolve shared commitments before the first attachment; group syntax
    // was checked before opening. Only these immutable identities are reused:
    // the kernel resolves each document and its custody witnesses inside each
    // ordinary attachment transaction.
    let documents = parse_evidence(&obj(Vec::new()), args, &mut book)?;
    let policy = policy()?;
    for vid in targets {
        attach_entry(
            &ctx.out,
            &mut book,
            &capability,
            who,
            vid,
            &documents,
            &policy,
        )?;
    }
    Ok(())
}

const ATTACHMENT_GROUP_EXAMPLE: &str = "fa document attach --entries '<JSON array of entry VIDs>' --evidence <oid>[:role]... --json, or --entries - for stdin; 1 to 4096 unique entries, 1 MiB input, and at most 16384 total citations";
const MAX_ATTACHMENT_GROUP_BYTES: usize = 1024 * 1024;
const MAX_ATTACHMENT_GROUP_MEMBERS: usize = 4096;
const MAX_ATTACHMENT_GROUP_CITATIONS: usize = 16384;

fn read_attachment_group(files: &Files, input: &str) -> Result<Vec<VId>, Fail> {
    let oversized = || usage("attachment group exceeds 1 MiB", ATTACHMENT_GROUP_EXAMPLE);
    let bytes = if input == "-" {
        match &files.stdin {
            Stdin::Forwarded(bytes) => {
                if bytes.len() > MAX_ATTACHMENT_GROUP_BYTES {
                    return Err(oversized());
                }
                bytes.clone()
            }
            Stdin::Missing => {
                return Err(usage(
                    "--entries - needs forwarded stdin",
                    ATTACHMENT_GROUP_EXAMPLE,
                ));
            }
            Stdin::Process => {
                let mut bytes = Vec::new();
                std::io::stdin()
                    .lock()
                    .take(MAX_ATTACHMENT_GROUP_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|error| {
                        usage(
                            format!("attachment group stdin: {error}"),
                            ATTACHMENT_GROUP_EXAMPLE,
                        )
                    })?;
                bytes
            }
        }
    } else {
        if input.len() > MAX_ATTACHMENT_GROUP_BYTES {
            return Err(oversized());
        }
        input.as_bytes().to_vec()
    };
    if bytes.len() > MAX_ATTACHMENT_GROUP_BYTES {
        return Err(oversized());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        usage(
            "attachment group must be UTF-8 JSON",
            ATTACHMENT_GROUP_EXAMPLE,
        )
    })?;
    let Json::Arr(values) = crate::json::parse(text).map_err(|error| {
        usage(
            format!("invalid attachment group JSON: {error}"),
            ATTACHMENT_GROUP_EXAMPLE,
        )
    })?
    else {
        return Err(usage(
            "attachment group must be a JSON array",
            ATTACHMENT_GROUP_EXAMPLE,
        ));
    };
    if values.is_empty() || values.len() > MAX_ATTACHMENT_GROUP_MEMBERS {
        return Err(usage(
            "attachment group needs 1 to 4096 entries",
            ATTACHMENT_GROUP_EXAMPLE,
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let text = value.as_str().ok_or_else(|| {
                usage(
                    format!("attachment group member {index} must be an entry VID string"),
                    ATTACHMENT_GROUP_EXAMPLE,
                )
            })?;
            let vid = parse_vid_arg(text, &format!("attachment group member {index}"))?;
            if !seen.insert(vid) {
                return Err(usage(
                    format!("duplicate attachment group entry at member {index}"),
                    ATTACHMENT_GROUP_EXAMPLE,
                ));
            }
            Ok(vid)
        })
        .collect()
}

fn admit_attachment(
    book: &mut fa::Book,
    who: VId,
    capability: &fa_policy::Capability,
) -> Result<(), Fail> {
    // Authorization precedes observation (doctrine 8): post on trunk, then
    // a currently admitted read of the whole entry the supplement names.
    fa_policy::admit(
        capability,
        &fa_policy::Intent {
            principal: who,
            trunk: true,
            op: fa_policy::Op::Post,
            book: book.context().book_id,
            legs: &[],
        },
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.read_scope(who, capability)??
        .admit_whole_book(None)??;
    Ok(())
}

fn attach_entry(
    out: &Out,
    book: &mut fa::Book,
    capability: &fa_policy::Capability,
    who: VId,
    vid: VId,
    documents: &[EvidenceRef],
    policy: &EvidencePolicy,
) -> Result<(), Fail> {
    // Earlier members may advance past a capability's expiry. Re-admit
    // before observing even the next target's existence, including retries.
    // The kernel independently rechecks authority before its idempotency read.
    admit_attachment(book, who, capability)?;
    let Some((entry, _)) = book.read_entry(capability, vid)?? else {
        return Err(usage(
            format!("no entry {:032x} in this book", vid.0),
            "pass a committed entry vid from `fa post` or `fa explain balance`",
        ));
    };
    let supplement = fa_journal::evidence::SupplementalEvidence {
        book_id: book.context().book_id,
        entry_ref: fa_model::EntryRef {
            vid,
            entry_digest: entry.entry_digest,
        },
        documents: documents.to_vec(),
        attached_by: who,
    };
    let attached = book.attach_evidence(capability, &supplement)??;
    out.at_write(book, attached.recorded_at, attached.already_recorded)?;
    let cited: Vec<Json> = supplement
        .documents
        .iter()
        .map(|d| {
            obj(vec![
                ("document_oid", s(hex(&d.document_oid.0))),
                ("doc_commit", s(hex(&d.doc_commit))),
                (
                    "role",
                    s(policy
                        .role_by_tag(d.role)
                        .map_or_else(|| d.role.to_string(), |r| r.name.clone())),
                ),
            ])
        })
        .collect();
    let supplement_hex = format!("{:032x}", attached.vid.0);
    out.event(
        "evidence_attached",
        vec![
            ("supplement_vid", s(&supplement_hex)),
            ("entry", s(format!("{:032x}", vid.0))),
            ("entry_digest", s(hex(&entry.entry_digest))),
            ("documents", Json::Arr(cited)),
            ("body_digest", s(hex(&attached.body_digest))),
            ("recorded_at", Json::Int(i128::from(attached.recorded_at.0))),
            ("already_recorded", Json::Bool(attached.already_recorded)),
        ],
        &format!(
            "{} supplement {supplement_hex}: {} document(s) supporting entry {:032x} at {}",
            if attached.already_recorded {
                "already recorded"
            } else {
                "recorded"
            },
            supplement.documents.len(),
            vid.0,
            attached.recorded_at.0
        ),
    );
    Ok(())
}

/// `fa document extract <oid> [--tool pdf-text|focr|fw] [--kind <Kind>]`
/// (plan §9.1; fa-646's pipeline): the source document's text as a derived
/// text Document. Its bytes bind the source oid (`fa:derived-document:v1`),
/// so the lineage is part of its identity. `pdf-text` (the default) reads a
/// PDF's text layer deterministically, so the same source gives the same
/// document; `focr` (OCR of an image or scan) and `fw` (an audio transcript)
/// run the owner's tools as subprocesses and record `replayable = false`.
/// The upload is admitted and graded like `fa document add`, by who runs it,
/// never the source's grade.
fn extract_doc(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str =
        "fa document extract <oid> [--tool pdf-text|focr|fw] [--kind Invoice] --book <dir> --json";
    let oid_text = args.positional.get(2).ok_or_else(|| {
        usage(
            "`fa document extract` needs the source document's oid",
            EXAMPLE,
        )
    })?;
    if let Some(extra) = args.positional.get(3) {
        return Err(usage(format!("unexpected argument `{extra}`"), EXAMPLE));
    }
    let source_oid = Oid(hex32(oid_text, "document oid")?);
    let tool = args.flag("--tool").unwrap_or("pdf-text");
    if !matches!(tool, "pdf-text" | "focr" | "fw") {
        return Err(named("extraction tool", tool, &["pdf-text", "focr", "fw"]));
    }
    let policy = policy()?;
    let kind_override = match args.flag("--kind") {
        Some(name) => Some(
            policy
                .kind_by_name(name)
                .ok_or_else(|| {
                    let names: Vec<&str> = policy.kinds.iter().map(|k| k.name.as_str()).collect();
                    named("document kind", name, &names)
                })?
                .tag,
        ),
        None => None,
    };
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "post"])?;
    let authority = ctx.authority().cloned();
    // Authorization precedes observation (doctrine 8): both the upload and the
    // source read are admitted before stamping the book or reading the source.
    let mut book = ctx.books.open_admitted(args, |book| {
        if let Some(authority) = &authority {
            book.preflight_intake(authority.capability(), fa::IntakeAction::Upload)??;
        }
        fa_policy::admit_read(&capability, capability.holder(), book.context().book_id)
            .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        Ok(())
    })?;
    let source = match book.read_document_for(&capability, &source_oid)?? {
        DocumentRead::Full(doc) => doc,
        DocumentRead::Redacted(_) => {
            return Err(usage(
                "extraction reads the whole document; this capability sees its redacted view",
                "extract under a capability that reveals the document (`--grant privileged`)",
            ));
        }
    };
    let kind = kind_override.unwrap_or(source.kind);
    let derived = if tool == "pdf-text" {
        fa::extract_pdf_text_layer(&source, who, kind).map_err(Fail::Refusal)?
    } else {
        run_extraction_tool(tool, &source, &source_oid, who, kind)?
    };
    let added = if let Some(authority) = &authority {
        book.upload_document(
            authority.capability(),
            fa_journal::UploadRequest {
                kind: derived.document.kind,
                mime: derived.document.mime.clone(),
                bytes: derived.document.bytes.clone(),
                asserted_grade: None,
            },
        )??
    } else {
        // `fa document add`'s honest default: a derived text is never graded
        // above who produced it.
        let grade = policy
            .grade_by_name("AgentUpload")
            .ok_or_else(|| Fail::Internal("missing AgentUpload grade".into()))?;
        book.add_document(&Document {
            grade: grade.tag,
            ..derived.document.clone()
        })??
    };
    ctx.out.at_book(&book)?;
    let kind_out = policy
        .kind_by_tag(added.kind)
        .map_or_else(|| added.kind.to_string(), |k| k.name.clone());
    let grade_out = policy
        .grade_by_tag(added.grade)
        .map_or_else(|| added.grade.to_string(), |g| g.name.clone());
    let oid = hex(&added.oid.0);
    let commit = hex(&added.doc_commit);
    let source_hex = hex(&source_oid.0);
    ctx.out.event(
        "document_extracted",
        vec![
            ("oid", s(&oid)),
            ("doc_commit", s(&commit)),
            ("source_oid", s(&source_hex)),
            ("kind", s(&kind_out)),
            ("grade", s(&grade_out)),
            ("self_sourced", Json::Bool(self_sourced(&policy, added.grade))),
            ("size", Json::Int(i128::from(added.size))),
            ("recorded_at", Json::Int(i128::from(added.recorded_at.0))),
            ("already_recorded", Json::Bool(added.already_recorded)),
            (
                "extraction",
                extraction_json(&oid, &[derived.source_oid], &derived.metadata),
            ),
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
            "{} derived document {oid} ({kind_out}, {grade_out}): {} text of {source_hex}, {} bytes, at {}; read it with fa document read {oid}",
            if added.already_recorded {
                "already recorded:"
            } else {
                "recorded"
            },
            derived.metadata.method.name(),
            derived.metadata.extracted_text.len(),
            added.recorded_at.0
        ),
    );
    Ok(())
}

/// The file extension an extraction tool reads `mime` by (focr takes images
/// and PDFs, fw audio and video); `bin` for anything else.
fn tool_input_extension(mime: &str) -> &'static str {
    let base = mime.split(';').next().unwrap_or("").trim();
    match base {
        "application/pdf" => "pdf",
        "image/png" => "png",
        "image/jpeg" | "image/jpg" => "jpg",
        "image/tiff" => "tiff",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "audio/wav" | "audio/x-wav" | "audio/wave" => "wav",
        "audio/mpeg" | "audio/mp3" => "mp3",
        "audio/flac" => "flac",
        "audio/ogg" => "ogg",
        "audio/mp4" | "audio/m4a" | "audio/x-m4a" => "m4a",
        "video/mp4" => "mp4",
        _ => "bin",
    }
}

/// Run an owner extraction tool (`focr` for images and scanned PDFs, `fw`
/// for audio) over a private copy of the source (mode 0600, never an
/// existing path), removed afterwards whatever the outcome. The tool's name
/// is fixed and resolved in PATH, never a caller's path. A tool that is not
/// installed, or has no model, did not run: an environment failure (exit 4),
/// never invented text.
fn run_extraction_tool(
    tool: &str,
    source: &Document,
    source_oid: &Oid,
    who: VId,
    kind: u8,
) -> Result<fa::DerivedDocumentResult, Fail> {
    let input = std::env::temp_dir().join(format!(
        "fa-extract-{}-{}.{}",
        std::process::id(),
        hex(&source_oid.0),
        tool_input_extension(&source.mime)
    ));
    let shown = input.display().to_string();
    write_new(
        &input,
        &shown,
        &source.bytes,
        "extraction input",
        "temporary",
    )?;
    let outcome = if tool == "fw" {
        fa::run_fw_extraction(source, &input, who, kind, &fa::FwConfig::default())
    } else {
        fa::run_focr_extraction(source, &input, who, kind, &fa::FocrConfig::default())
    };
    // The copy may hold privileged bytes: it goes whether the tool ran or not.
    std::fs::remove_file(&input).map_err(|e| {
        Fail::Io(format!(
            "could not remove the extraction input {shown}: {e}; remove it by hand, it holds the source document's bytes"
        ))
    })?;
    match outcome.map_err(Fail::Refusal)? {
        fa::ExternalToolOutcome::Completed(derived) => Ok(derived),
        fa::ExternalToolOutcome::Unrun { binary, reason } => Err(Fail::Environment(format!(
            "`{binary}` did not run: {reason}; install it (franken_ocr provides focr, franken_whisper provides fw), or extract a PDF's text layer with --tool pdf-text"
        ))),
    }
}

/// The `extraction` shape of a derived text document `holder`: how it was
/// extracted, the sources its bytes bind, and the text as untrusted content.
fn extraction_json(
    holder: &str,
    sources: &[Oid],
    meta: &fa_journal::DerivedExtractionMetadata,
) -> Json {
    obj(vec![
        ("method", s(meta.method.name())),
        ("tool_name", s(&meta.tool_name)),
        ("tool_version", s(&meta.tool_version)),
        (
            "command_line",
            Json::Arr(meta.command_line.iter().map(s).collect()),
        ),
        ("replayable", Json::Bool(meta.replayable)),
        (
            "sources",
            Json::Arr(sources.iter().map(|o| s(hex(&o.0))).collect()),
        ),
        (
            "text",
            obj(vec![
                ("untrusted_content", s(&meta.extracted_text)),
                ("source", s(format!("D:{holder}"))),
            ]),
        ),
    ])
}

fn read_doc(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let oid_text = args
        .positional
        .get(2)
        .map(String::as_str)
        .or_else(|| args.flag("--document"))
        .ok_or_else(|| {
            usage(
                "`fa document read` needs a document oid",
                "fa document read <oid> [--out <file>] --book <dir> --json",
            )
        })?;
    let oid = Oid(hex32(oid_text, "document oid")?);
    let out_path = args.flag("--out");
    let policy = policy()?;
    let capability = ctx.capability(args, &["read"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_read(&capability, capability.holder(), book.context().book_id)
            .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        Ok(())
    })?;
    let read = book.read_document_for(&capability, &oid)??;
    ctx.out.at_book(&book)?;
    match read {
        DocumentRead::Full(doc) => {
            if let Some(path) = out_path {
                write_new(
                    &ctx.files.resolve(path),
                    path,
                    &doc.bytes,
                    "document",
                    "--out",
                )?;
            }
            let kind_out = policy
                .kind_by_tag(doc.kind)
                .map_or_else(|| doc.kind.to_string(), |k| k.name.clone());
            let grade_out = policy
                .grade_by_tag(doc.grade)
                .map_or_else(|| doc.grade.to_string(), |g| g.name.clone());
            let oid_hex = hex(&oid.0);
            let commit_hex = hex(&doc.doc_commit());
            let bytes_hex = hex(&doc.bytes);
            // A derived document's bytes are its binary envelope, readable
            // UTF-8 or not: its text is `extraction.text`, never `text`.
            let extraction = fa_journal::decode_extraction_derivation(&doc.bytes)
                .map_or(Json::Null, |(sources, meta)| {
                    extraction_json(&oid_hex, &sources, &meta)
                });
            let text = match std::str::from_utf8(&doc.bytes) {
                Ok(utf8) if extraction == Json::Null => Json::Obj(vec![
                    ("untrusted_content".into(), s(utf8)),
                    ("source".into(), s(format!("D:{oid_hex}"))),
                ]),
                _ => Json::Null,
            };
            ctx.out.event(
                "document_read",
                vec![
                    ("oid", s(&oid_hex)),
                    ("doc_commit", s(&commit_hex)),
                    ("view", s("full")),
                    ("kind", s(&kind_out)),
                    ("mime", s(&doc.mime)),
                    ("grade", s(&grade_out)),
                    ("size", Json::Int(doc.bytes.len() as i128)),
                    ("bytes_hex", s(&bytes_hex)),
                    ("text", text),
                    ("extraction", extraction),
                    ("disclosed_chunks", Json::Null),
                    ("withheld_chunks", Json::Null),
                    ("view_commit", Json::Null),
                    ("out", out_path.map_or(Json::Null, s)),
                ],
                &format!(
                    "document {oid_hex}: full view ({kind_out}, {grade_out}, {} bytes)",
                    doc.bytes.len()
                ),
            );
        }
        DocumentRead::Redacted(view) => {
            if out_path.is_some() {
                return Err(usage(
                    "--out writes full document bytes; a redacted view carries withheld chunks",
                    "use `fa document disclose <oid> --chunk <n> [--out <file>]` for selective disclosure, or read with `--grant privileged`",
                ));
            }
            let kind_out = policy
                .kind_by_tag(view.kind)
                .map_or_else(|| view.kind.to_string(), |k| k.name.clone());
            let disclosed = view
                .chunks
                .iter()
                .filter(|c| matches!(c, ViewChunk::Disclosed(_)))
                .count();
            let withheld = view.chunks.len().saturating_sub(disclosed);
            let view_commit = view.view_commit().map_err(BookError::Kernel)?;
            let oid_hex = hex(&oid.0);
            ctx.out.event(
                "document_read",
                vec![
                    ("oid", s(&oid_hex)),
                    ("doc_commit", s(hex(&view.doc_commit))),
                    ("view", s("redacted")),
                    ("kind", s(&kind_out)),
                    ("mime", Json::Null),
                    ("grade", Json::Null),
                    ("size", Json::Int(i128::from(view.size))),
                    ("bytes_hex", Json::Null),
                    ("text", Json::Null),
                    ("extraction", Json::Null),
                    ("disclosed_chunks", Json::Int(disclosed as i128)),
                    ("withheld_chunks", Json::Int(withheld as i128)),
                    ("view_commit", s(hex(&view_commit))),
                    ("out", Json::Null),
                ],
                &format!(
                    "document {oid_hex}: redacted view ({kind_out}, {} bytes, {disclosed} disclosed / {withheld} withheld chunks)",
                    view.size
                ),
            );
        }
    }
    Ok(())
}

fn redact_doc(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let oid_text = args
        .positional
        .get(2)
        .map(String::as_str)
        .or_else(|| args.flag("--document"))
        .ok_or_else(|| {
            usage(
                "`fa document redact` needs a document oid",
                "fa document redact <oid> --book <dir> --json",
            )
        })?;
    let oid = Oid(hex32(oid_text, "document oid")?);
    let capability = ctx.capability(args, &["privileged"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::Privileged,
                book: book.context().book_id,
                legs: &[],
            },
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        if let Some(contract) = capability.redaction() {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::OutOfScope {
                    caveat: "redaction",
                    value: format!(
                        "deriving a redacted view from unredacted bytes (the token is confined to contract {contract}'s views)"
                    ),
                },
            )));
        }
        book.admit_current(&capability)??;
        Ok(())
    })?;
    let derived = book.derive_redacted_view(&capability, &oid)??;
    ctx.out.at_book(&book)?;
    let oid_hex = hex(&oid.0);
    let view_vid = format!("{:032x}", derived.view.0);
    let commit_hex = hex(&derived.view_commit);
    ctx.out.event(
        "redacted_view_derived",
        vec![
            ("oid", s(&oid_hex)),
            ("view_vid", s(&view_vid)),
            ("view_commit", s(&commit_hex)),
            ("contract", Json::Int(i128::from(derived.contract))),
            ("recorded_at", Json::Int(i128::from(derived.recorded_at.0))),
            ("already_recorded", Json::Bool(derived.already_recorded)),
        ],
        &format!(
            "redacted view {view_vid} of document {oid_hex} under contract {} (recorded at {})",
            derived.contract, derived.recorded_at.0
        ),
    );
    Ok(())
}

fn disclose_doc(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let oid_text = args
        .positional
        .get(2)
        .map(String::as_str)
        .or_else(|| args.flag("--document"))
        .ok_or_else(|| {
            usage(
                "`fa document disclose` needs a document oid",
                "fa document disclose <oid> [--chunk <index>]... [--out <file>] --book <dir> --json",
            )
        })?;
    let oid = Oid(hex32(oid_text, "document oid")?);
    let mut chunks = Vec::new();
    for raw in args.flag_all("--chunk") {
        let index: u64 = raw.parse().map_err(|_| {
            usage(
                format!("--chunk `{raw}` must be a non-negative integer chunk index"),
                "--chunk 0",
            )
        })?;
        chunks.push(index);
    }
    let out_path = args.flag("--out");
    let policy = policy()?;
    let capability = ctx.capability(args, &["read", "produce"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_read(&capability, capability.holder(), book.context().book_id)
            .and_then(|()| {
                fa_policy::require(
                    &capability,
                    fa_policy::Op::Produce,
                    "exporting document disclosures",
                )
            })
            .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        Ok(())
    })?;
    let artifact = book.export_document_disclosure(&capability, &oid, &chunks)??;
    ctx.out.at_book(&book)?;
    if let Some(path) = out_path {
        write_new(
            &ctx.files.resolve(path),
            path,
            &artifact.bytes,
            "document disclosure",
            "--out",
        )?;
    }
    let oid_hex = hex(&oid.0);
    let kind_out = policy
        .kind_by_tag(artifact.kind)
        .map_or_else(|| artifact.kind.to_string(), |k| k.name.clone());
    let (access_str, contract_val) = match artifact.access {
        fa::DisclosureAccess::Full => ("full", Json::Null),
        fa::DisclosureAccess::Redacted { contract } => {
            ("redacted", Json::Int(i128::from(contract)))
        }
    };
    let req_json: Vec<Json> = artifact
        .requested_chunks
        .iter()
        .map(|c| Json::Int(i128::from(*c)))
        .collect();
    let disclosed_len = artifact.requested_chunks.len();
    ctx.out.event(
        "document_disclosure_exported",
        vec![
            ("oid", s(&oid_hex)),
            ("doc_commit", s(hex(&artifact.doc_commit))),
            ("kind", s(&kind_out)),
            ("document_length", Json::Int(i128::from(artifact.document_length))),
            ("requested_chunks", Json::Arr(req_json)),
            ("access", s(access_str)),
            ("contract", contract_val),
            ("byte_len", Json::Int(artifact.bytes.len() as i128)),
            ("bytes", s(hex(&artifact.bytes))),
            ("out", out_path.map_or(Json::Null, s)),
        ],
        &format!(
            "exported document disclosure for {oid_hex} ({disclosed_len} chunk(s) disclosed, {} bytes)",
            artifact.bytes.len()
        ),
    );
    Ok(())
}

fn custody_doc(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let oid_text = args
        .positional
        .get(2)
        .map(String::as_str)
        .or_else(|| args.flag("--document"))
        .ok_or_else(|| {
            usage(
                "`fa document custody` needs a document oid",
                "fa document custody <oid> [--to <principal>] --book <dir> --json",
            )
        })?;
    let oid = Oid(hex32(oid_text, "document oid")?);
    let oid_hex = hex(&oid.0);
    if let Some(to_text) = args.flag("--to") {
        let to = parse_principal_or_vid(to_text);
        let capability = ctx.capability(args, &["post"])?;
        let mut book = ctx.books.open_admitted(args, |book| {
            fa_policy::admit(
                &capability,
                &fa_policy::Intent {
                    principal: capability.holder(),
                    trunk: true,
                    op: fa_policy::Op::Post,
                    book: book.context().book_id,
                    legs: &[],
                },
            )
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            book.admit_current(&capability)??;
            Ok(())
        })?;
        let moved = book.transfer_custody(&capability, &oid, to)??;
        ctx.out.at_book(&book)?;
        let event_vid = format!("{:032x}", moved.event.0);
        let to_hex = format!("{:032x}", to.0);
        ctx.out.event(
            "custody_transferred",
            vec![
                ("oid", s(&oid_hex)),
                ("event_vid", s(&event_vid)),
                ("index", Json::Int(i128::from(moved.index))),
                ("to", s(&to_hex)),
                ("recorded_at", Json::Int(i128::from(moved.recorded_at.0))),
            ],
            &format!(
                "transferred custody of document {oid_hex} to {to_hex} (event #{}, recorded at {})",
                moved.index, moved.recorded_at.0
            ),
        );
        return Ok(());
    }
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let book = ctx
        .books
        .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
    let chain = book.custody_chain(&cap, &oid)??;
    if chain.is_empty() {
        held_document(&book, &cap, &oid)?;
    }
    ctx.out.at_book(&book)?;
    let events = custody_events(&chain)?;
    ctx.out.event(
        "custody_chain",
        vec![("oid", s(&oid_hex)), ("events", Json::Arr(events))],
        &format!("document {oid_hex}: {} custody event(s)", chain.len()),
    );
    Ok(())
}

/// The document `oid` names, or the refusal for one this book does not hold.
fn held_document(
    book: &fa::Book,
    cap: &fa::Capability,
    oid: &Oid,
) -> Result<fa_journal::evidence::DocumentSummary, Fail> {
    book.documents(cap, None)??
        .into_iter()
        .find(|d| d.oid == *oid)
        .ok_or_else(|| {
            Fail::Refusal(fa_journal::refusal::Refusal::new(
                fa_journal::refusal::code::EVIDENCE_UNKNOWN,
                fa_journal::refusal::exit::REFUSAL,
                format!("document {} is not held by this book", hex(&oid.0)),
                "plan §9 (a document is held once fa document add records it)",
                "list the documents the book holds with `fa document list --json`",
            ))
        })
}

/// A custody chain as `document custody` and `document show` report it.
fn custody_events(chain: &[(fa_journal::CustodyEvent, CommitSeq)]) -> Result<Vec<Json>, Fail> {
    let mut events = Vec::with_capacity(chain.len());
    for (ev, seq) in chain {
        let digest = ev.digest().map_err(BookError::Kernel)?;
        let (kind, from) = match &ev.body {
            CustodyBody::Receipt { .. } => ("receipt", Json::Null),
            CustodyBody::Transfer { from, .. } => ("transfer", s(format!("{:032x}", from.0))),
        };
        events.push(obj(vec![
            ("index", Json::Int(i128::from(ev.index))),
            ("kind", s(kind)),
            ("holder", s(format!("{:032x}", ev.holder().0))),
            ("from", from),
            ("digest", s(hex(&digest))),
            ("prev_digest", s(hex(&ev.prev_digest))),
            ("recorded_at", Json::Int(i128::from(seq.0))),
        ]));
    }
    Ok(events)
}

fn erase_doc(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let subject_text = args
        .positional
        .get(2)
        .map(String::as_str)
        .or_else(|| args.flag("--subject"))
        .ok_or_else(|| {
            usage(
                "`fa erase` needs a subject vid or document oid",
                "fa erase <subject_vid_or_oid> --book <dir> --json",
            )
        })?;
    let subject = parse_subject_vid(subject_text, "erase subject")?;
    let capability = ctx.capability(args, &["erase"])?;
    let book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::Erase,
                book: book.context().book_id,
                legs: &[],
            },
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        Ok(())
    })?;
    let refusal = book.erasure_cut(&capability, subject)?;
    Err(Fail::Refusal(refusal))
}

fn encode_release_plan(plan: &fa_journal::ReleasePlan) -> Result<Vec<u8>, Fail> {
    let mut w = Writer::new();
    w.fixed(HOLD_PLAN_DOMAIN)
        .u16(HOLD_PLAN_VERSION)
        .u128(plan.hold.0)
        .fixed(&plan.authority.0)
        .u128(plan.principal_ref.0)
        .i32(plan.effective_date.0)
        .bytes(&plan.idempotency_key);
    plan.description.encode(&mut w);
    w.finish()
        .map_err(|e| Fail::Internal(format!("release plan encode: {e}")))
}

fn decode_release_plan(bytes: &[u8]) -> Result<fa_journal::ReleasePlan, Fail> {
    let mut r = Reader::new(bytes);
    let plan = (|| -> Result<fa_journal::ReleasePlan, fa_model::DecodeError> {
        let domain: [u8; 20] = r.fixed("hold_plan.domain")?;
        if domain != *HOLD_PLAN_DOMAIN {
            return Err(r.invalid("hold_plan.domain"));
        }
        if r.u16("hold_plan.version")? != HOLD_PLAN_VERSION {
            return Err(r.invalid("hold_plan.version"));
        }
        Ok(fa_journal::ReleasePlan {
            hold: VId(r.u128("hold_plan.hold")?),
            authority: Oid(r.fixed("hold_plan.authority")?),
            principal_ref: VId(r.u128("hold_plan.principal")?),
            effective_date: DateDay(r.i32("hold_plan.date")?),
            idempotency_key: r
                .bytes(fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES, "hold_plan.key")?
                .to_vec(),
            description: Erasable::decode(&mut r, fa_model::limits::MAX_DESCRIPTION_BYTES)?,
        })
    })()
    .and_then(|plan| {
        r.finish()?;
        Ok(plan)
    })
    .map_err(|e| {
        usage(
            format!("invalid legal hold release plan: {e}"),
            "plan first with `fa hold release <hold_vid> --plan-out <file>`",
        )
    })?;
    Ok(plan)
}

fn hold_doc(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(2).map(String::as_str) {
        Some("place") => {
            let authority_text = args.require("--authority", "<authority_document_oid>")?;
            let authority = Oid(hex32(authority_text, "--authority")?);
            let subject_flags = args.flag_all("--subject");
            let reach = match (subject_flags.is_empty(), hold_through_or_party(args)?) {
                (true, None) => {
                    return Err(usage(
                        "`fa hold place` needs --subject <vid|oid>, --through HEAD|<seq>, or --scope party:<code|vid> --purpose <text>",
                        "fa hold place --scope party:P-412 --purpose \"SEC inquiry\" --authority <document_oid> --book <dir> --json",
                    ));
                }
                (false, Some(_)) => {
                    return Err(usage(
                        "a hold names explicit subjects (--subject), the recorded book (--through / --scope book), or one party (--scope party:<code|vid>), not a combination",
                        "fa hold place --scope party:P-412 --purpose \"SEC inquiry\" --authority <document_oid> --book <dir> --json",
                    ));
                }
                (true, Some(reach)) => reach,
                (false, None) => {
                    if args.flag("--coverage").is_some()
                        || args.flag("--purpose").is_some()
                        || args.flag("--as-known-at").is_some()
                    {
                        return Err(usage(
                            "--coverage, --purpose and --as-known-at apply only to --scope party:<code|vid>",
                            "fa hold place --scope party:P-412 --purpose \"SEC inquiry\" --coverage continuing --authority <document_oid> --book <dir> --json",
                        ));
                    }
                    let mut subjects = Vec::with_capacity(subject_flags.len());
                    for s_flag in subject_flags {
                        subjects.push(parse_subject_vid(s_flag, "--subject")?);
                    }
                    fa_journal::HoldReach::Subjects(subjects)
                }
            };
            let is_party_reach = matches!(reach, fa_journal::HoldReach::Party(_));
            let date = match args.flag("--effective").or_else(|| args.flag("--date")) {
                Some(d) => DateDay::parse(d).map_err(|e| {
                    usage(
                        format!("effective date `{d}`: {e:?}"),
                        "--effective YYYY-MM-DD",
                    )
                })?,
                None => DateDay(0),
            };
            let description = args.flag("--description").unwrap_or("");
            let key =
                args.flag("--key")
                    .map(|k| k.as_bytes().to_vec())
                    .unwrap_or_else(|| {
                        let auth_hex = hex(&authority.0);
                        let kind = match &reach {
                            fa_journal::HoldReach::Subjects(_) => "place",
                            fa_journal::HoldReach::Through(_)
                            | fa_journal::HoldReach::ThroughHead => "place-book",
                            fa_journal::HoldReach::Party(spec) => {
                                return format!(
                                    "hold:place-party:{}:{}:{}",
                                    spec.selector.trim(),
                                    spec.coverage.name(),
                                    &auth_hex[..24]
                                )
                                .into_bytes();
                            }
                        };
                        format!("hold:{kind}:{}", &auth_hex[..32]).into_bytes()
                    });
            // On the embedded-owner route (no bound token), a party hold
            // defaults to hold+read unless the caller explicitly narrowed ops
            // via --grant; on any bound/token/MCP session ctx.capability
            // returns the bound capability verbatim so preserve-only tokens
            // without `read` commit the hold without disclosing subject IDs.
            let implied: &[&str] = if is_party_reach && args.flag_all("--grant").is_empty() {
                &["hold", "read"]
            } else {
                &["hold"]
            };
            let capability = ctx.capability(args, implied)?;
            let mut book = ctx.books.open_admitted(args, |book| {
                fa_policy::admit_class(
                    &capability,
                    &fa_policy::Intent {
                        principal: capability.holder(),
                        trunk: true,
                        op: fa_policy::Op::Hold,
                        book: book.context().book_id,
                        legs: &[],
                    },
                    fa_model::EntryClass::HOLD_CONTROL,
                )
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                if is_party_reach {
                    fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None)
                        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                }
                book.admit_current(&capability)??;
                Ok(())
            })?;
            let placed =
                book.place_legal_hold(&capability, reach, &authority, &key, date, description)??;
            ctx.out.at_book(&book)?;
            let hold_hex = format!("{:032x}", placed.hold.0);
            let subj_json: Vec<Json> = placed
                .subjects
                .iter()
                .map(|v| s(format!("{:032x}", v.0)))
                .collect();
            let party_json = placed
                .party
                .as_ref()
                .map(party_hold_summary_json)
                .unwrap_or(Json::Null);
            let scope = match (&placed.through, &placed.party) {
                (Some(through), _) => {
                    format!("everything recorded through sequence {}", through.0)
                }
                (None, Some(p)) if placed.disclosed => format!(
                    "party {} ({}, {} subject(s), closure {})",
                    p.party_code,
                    p.coverage.name(),
                    placed.subjects.len(),
                    hex(&p.closure_digest),
                ),
                (None, Some(p)) => format!(
                    "party {} ({}, undisclosed preservation commitment {})",
                    p.party_code,
                    p.coverage.name(),
                    hex(&p.closure_digest),
                ),
                (None, None) => format!("{} subject(s)", placed.subjects.len()),
            };
            ctx.out.event(
                "legal_hold_placed",
                vec![
                    ("hold_vid", s(&hold_hex)),
                    ("subjects", Json::Arr(subj_json)),
                    ("through", seq_or_null(placed.through)),
                    ("party", party_json),
                    ("disclosed", Json::Bool(placed.disclosed)),
                    ("authority", s(hex(&authority.0))),
                    ("recorded_at", Json::Int(i128::from(placed.recorded_at.0))),
                    ("already_recorded", Json::Bool(placed.already_recorded)),
                ],
                &format!(
                    "placed legal hold {hold_hex} over {scope} (recorded at {})",
                    placed.recorded_at.0
                ),
            );
            Ok(())
        }
        Some("release") => {
            let hold_text = args
                .positional
                .get(3)
                .map(String::as_str)
                .or_else(|| args.flag("--hold"))
                .ok_or_else(|| {
                    usage(
                        "`fa hold release` needs a hold vid",
                        "fa hold release <hold_vid> [--plan-out <file> | --plan <file> --approval <vid>] --book <dir> --json",
                    )
                })?;
            let hold = parse_vid_arg(hold_text, "hold vid")?;
            let who = ctx.principal(args);
            let capability = ctx.capability(args, &["hold"])?;
            let date = match args.flag("--effective").or_else(|| args.flag("--date")) {
                Some(d) => DateDay::parse(d).map_err(|e| {
                    usage(
                        format!("effective date `{d}`: {e:?}"),
                        "--effective YYYY-MM-DD",
                    )
                })?,
                None => DateDay(0),
            };
            let key = args
                .flag("--key")
                .map(|k| k.as_bytes().to_vec())
                .unwrap_or_else(|| format!("hold:release:{:032x}", hold.0).into_bytes());
            let approval_flags = args.flag_all("--approval");
            let is_dry_release = args.switch("--dry-run") || args.flag("--plan-out").is_some();
            let mut decoded_plan = None;
            let mut parsed_approval_vids = Vec::new();
            let mut book = ctx.books.open_admitted(args, |book| {
                fa_policy::admit_class(
                    &capability,
                    &fa_policy::Intent {
                        principal: who,
                        trunk: true,
                        op: fa_policy::Op::Hold,
                        book: book.context().book_id,
                        legs: &[],
                    },
                    fa_model::EntryClass::HOLD_CONTROL,
                )
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                book.admit_current(&capability)??;
                if is_dry_release {
                    if args.flag("--plan").is_some() || !approval_flags.is_empty() {
                        return Err(usage(
                            "--plan-out / --dry-run prepares a release plan and commits nothing",
                            "commit with `fa hold release <hold_vid> --plan <file> --approval <vid>`",
                        ));
                    }
                } else {
                    if let Some(path) = args.flag("--plan") {
                        let bytes = read_plan_bytes(
                            &ctx.files,
                            path,
                            HOLD_PLAN_DOMAIN,
                            "legal hold release",
                        )?;
                        let decoded = decode_release_plan(&bytes)?;
                        if decoded.hold != hold {
                            return Err(usage(
                                format!(
                                    "{path} plans release of hold {:032x}, not {:032x}",
                                    decoded.hold.0, hold.0
                                ),
                                "pass the release plan written for this hold",
                            ));
                        }
                        decoded_plan = Some(decoded);
                    }
                    parsed_approval_vids = approval_flags
                        .iter()
                        .map(|v| parse_vid_arg(v, "--approval"))
                        .collect::<Result<Vec<_>, Fail>>()?;
                }
                Ok(())
            })?;
            if is_dry_release {
                let plan = book.plan_legal_hold_release(&capability, hold, who, date, &key)??;
                let digest = book.legal_hold_release_digest(&plan)?;
                let bytes = encode_release_plan(&plan)?;
                let plan_out = args.flag("--plan-out");
                if let Some(path) = plan_out {
                    write_post_plan(&ctx.files, path, &bytes)?;
                }
                ctx.out.at_book(&book)?;
                let hold_hex = format!("{:032x}", hold.0);
                let digest_hex = hex(&digest);
                ctx.out.event(
                    "legal_hold_release_planned",
                    vec![
                        ("hold_vid", s(&hold_hex)),
                        ("proposal_digest", s(&digest_hex)),
                        ("bytes", s(hex(&bytes))),
                        ("plan", plan_out.map_or(Json::Null, s)),
                    ],
                    &format!(
                        "planned release of legal hold {hold_hex}; approvals bind proposal {digest_hex}"
                    ),
                );
                return Ok(());
            }
            let plan = match decoded_plan {
                Some(decoded) => decoded,
                None => book.plan_legal_hold_release(&capability, hold, who, date, &key)??,
            };
            let digest = book.legal_hold_release_digest(&plan)?;
            let approvals = parsed_approval_vids
                .into_iter()
                .map(|approval_vid| ApprovalRef {
                    approval_vid,
                    approved_digest: digest,
                })
                .collect::<Vec<_>>();
            let released = book.release_legal_hold(&plan, &capability, &approvals)??;
            ctx.out.at_book(&book)?;
            let release_hex = format!("{:032x}", released.release.0);
            let hold_hex = format!("{:032x}", released.hold.0);
            ctx.out.event(
                "legal_hold_released",
                vec![
                    ("release_vid", s(&release_hex)),
                    ("hold_vid", s(&hold_hex)),
                    ("recorded_at", Json::Int(i128::from(released.recorded_at.0))),
                    ("already_recorded", Json::Bool(released.already_recorded)),
                ],
                &format!(
                    "released legal hold {hold_hex} (release entry {release_hex}, recorded at {})",
                    released.recorded_at.0
                ),
            );
            Ok(())
        }
        Some("show") => {
            let hold_text = args
                .positional
                .get(3)
                .map(String::as_str)
                .or_else(|| args.flag("--hold"))
                .ok_or_else(|| {
                    usage(
                        "`fa hold show` needs a hold vid",
                        "fa hold show <hold_vid> --book <dir> --json",
                    )
                })?;
            let hold_vid = parse_vid_arg(hold_text, "hold vid")?;
            let who = ctx.principal(args);
            let cap = ctx.capability(args, &["read"])?;
            let book = ctx
                .books
                .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
            let Some(hold) = book.legal_hold(&cap, hold_vid)?? else {
                return Err(usage(
                    format!("no legal hold {:032x} in this book", hold_vid.0),
                    "pass the hold_vid printed by `fa hold place --json`",
                ));
            };
            ctx.out.at_book(&book)?;
            let hold_hex = format!("{:032x}", hold.hold.0);
            let subj_json: Vec<Json> = hold
                .subjects
                .iter()
                .map(|v| s(format!("{:032x}", v.0)))
                .collect();
            let (release_vid, released_at) = match hold.released {
                Some((vid, seq)) => (s(format!("{:032x}", vid.0)), Json::Int(i128::from(seq.0))),
                None => (Json::Null, Json::Null),
            };
            let party_json = hold
                .party
                .as_ref()
                .map(party_hold_scope_json)
                .unwrap_or(Json::Null);
            ctx.out.event(
                "legal_hold",
                vec![
                    ("hold_vid", s(&hold_hex)),
                    ("authority", s(hex(&hold.authority.0))),
                    ("subjects", Json::Arr(subj_json)),
                    ("through", seq_or_null(hold.through)),
                    ("party", party_json),
                    ("issued_by", s(format!("{:032x}", hold.issued_by.0))),
                    ("placed_at", Json::Int(i128::from(hold.placed_at.0))),
                    ("active", Json::Bool(hold.released.is_none())),
                    ("release_vid", release_vid),
                    ("released_at", released_at),
                ],
                &format!(
                    "legal hold {hold_hex}: {} ({}, placed at {})",
                    if hold.released.is_none() {
                        "active"
                    } else {
                        "released"
                    },
                    match (&hold.through, &hold.party) {
                        (Some(through), _) => {
                            format!("everything recorded through sequence {}", through.0)
                        }
                        (None, Some(p)) => format!(
                            "party {} ({}, {} initial subject(s))",
                            p.party_code,
                            p.coverage.name(),
                            hold.subjects.len()
                        ),
                        (None, None) => format!("{} subject(s)", hold.subjects.len()),
                    },
                    hold.placed_at.0
                ),
            );
            Ok(())
        }
        Some("workpaper") => {
            const FIX: &str = "fa document hold workpaper <hold_vid> [--as-known-at HEAD|<seq>] [--interpretation <text>] --book <dir> --json";
            let hold_text = args
                .positional
                .get(3)
                .map(String::as_str)
                .or_else(|| args.flag("--hold"))
                .ok_or_else(|| usage("`fa document hold workpaper` needs a hold vid", FIX))?;
            let hold_vid = parse_vid_arg(hold_text, "hold vid")?;
            let as_known_at = parse_hold_known_at(args, FIX)?;
            let interpretation = args.flag("--interpretation").map(str::to_string);
            let who = ctx.principal(args);
            let cap = ctx.capability(args, &["read"])?;
            let book = ctx
                .books
                .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
            let workpaper = book.party_hold_workpaper(
                &cap,
                &fa::PartyHoldWorkpaperSpec {
                    hold_vid,
                    as_known_at,
                    interpretation,
                },
            )??;
            ctx.out.at_book(&book)?;
            let hold_hex = format!("{:032x}", workpaper.reach_rule.hold_vid.0);
            let digest_hex = hex(&workpaper.workpaper_digest);
            let (reach_rule_json, observed_facts_json, interpretation_json) =
                party_hold_workpaper_sections_json(&workpaper);
            ctx.out.event(
                "party_hold_workpaper",
                vec![
                    ("hold_vid", s(&hold_hex)),
                    ("workpaper_digest", s(&digest_hex)),
                    ("reach_rule", reach_rule_json),
                    ("observed_facts", observed_facts_json),
                    ("interpretation", interpretation_json),
                ],
                &format!(
                    "party hold workpaper {hold_hex} (party {}, {}, {} subject(s), {} bank line(s), {} access event(s), digest {digest_hex})",
                    workpaper.reach_rule.party_code,
                    workpaper.reach_rule.coverage.name(),
                    workpaper.observed_facts.subjects.len(),
                    workpaper.observed_facts.bank_lines.len(),
                    workpaper.observed_facts.access_trail.len(),
                ),
            );
            Ok(())
        }
        Some("list") => {
            // The holds active on one subject (an entry, a document or any
            // held vertex), ascending: what blocks its erasure or release.
            const FIX: &str = "fa document hold list --subject <vid|oid> --book <dir> --json";
            let subject = match args.flag_all("--subject").as_slice() {
                [one] => parse_subject_vid(one, "--subject")?,
                _ => {
                    return Err(usage(
                        "`fa document hold list` takes exactly one --subject <vid|oid>",
                        FIX,
                    ));
                }
            };
            if args.positional.len() != 3 {
                return Err(usage("`fa document hold list` takes no argument", FIX));
            }
            let who = ctx.principal(args);
            let cap = ctx.capability(args, &["read"])?;
            let book = ctx
                .books
                .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
            let holds = book.legal_holds_on(&cap, subject)??;
            ctx.out.at_book(&book)?;
            ctx.out.event(
                "legal_holds",
                vec![
                    ("subject", s(format!("{:032x}", subject.0))),
                    (
                        "holds",
                        Json::Arr(holds.iter().map(|v| s(format!("{:032x}", v.0))).collect()),
                    ),
                ],
                &if holds.is_empty() {
                    format!("no active legal hold on {:032x}", subject.0)
                } else {
                    format!(
                        "{} active legal hold(s) on {:032x}: {}",
                        holds.len(),
                        subject.0,
                        holds
                            .iter()
                            .map(|v| format!("{:032x}", v.0))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                },
            );
            Ok(())
        }
        other => Err(usage(
            format!(
                "`fa hold` needs `place`, `release`, `show`, `list` or `workpaper`{}",
                other.map_or_else(String::new, |o| format!(" (got `{o}`)"))
            ),
            "fa hold place|release|show|list|workpaper ...",
        )),
    }
}

fn seq_or_null(seq: Option<CommitSeq>) -> Json {
    seq.map_or(Json::Null, |s| Json::Int(i128::from(s.0)))
}

fn parse_hold_known_at(args: &Args, fix: &str) -> Result<Option<CommitSeq>, Fail> {
    match args.flag_all("--as-known-at").as_slice() {
        [] => Ok(None),
        ["HEAD"] => Ok(None),
        [raw] => match raw.parse::<u64>() {
            Ok(0) => Err(usage("--as-known-at sequence must be at least 1", fix)),
            Ok(seq) => Ok(Some(CommitSeq(seq))),
            Err(_) => Err(usage(
                format!("--as-known-at `{raw}` must be HEAD or a positive commit sequence"),
                fix,
            )),
        },
        _ => Err(usage("--as-known-at is given at most once", fix)),
    }
}

/// `--through HEAD|<seq>`, `--scope book`, or `--scope party:<code|vid>`.
fn hold_through_or_party(args: &Args) -> Result<Option<fa_journal::HoldReach>, Fail> {
    const BOOK_FIX: &str =
        "fa hold place --through HEAD|<seq> --authority <document_oid> --book <dir> --json";
    const PARTY_FIX: &str = "fa hold place --scope party:<code|vid> --purpose \"<authorized purpose>\" [--coverage snapshot|continuing] --authority <document_oid> --book <dir> --json";
    match args.flag_all("--scope").as_slice() {
        [] => {}
        ["book"] if args.flag("--through").is_none() => {
            if args.flag("--coverage").is_some()
                || args.flag("--purpose").is_some()
                || args.flag("--as-known-at").is_some()
            {
                return Err(usage(
                    "--coverage, --purpose and --as-known-at apply only to --scope party:<code|vid>",
                    PARTY_FIX,
                ));
            }
            return Ok(Some(fa_journal::HoldReach::ThroughHead));
        }
        ["book"] => {}
        [raw] if raw.starts_with("party:") => {
            if !args.flag_all("--through").is_empty() {
                return Err(usage(
                    "cannot combine --scope party:<code|vid> with --through",
                    PARTY_FIX,
                ));
            }
            let selector = raw.trim_start_matches("party:").trim();
            if selector.is_empty() {
                return Err(usage(
                    "--scope party:<code|vid> requires a non-empty Party code or 32-hex Party VId",
                    PARTY_FIX,
                ));
            }
            let coverage = match args.flag_all("--coverage").as_slice() {
                [] => fa_journal::HoldCoverage::Snapshot,
                [one] => fa_journal::HoldCoverage::parse(one).ok_or_else(|| {
                    usage(
                        format!(
                            "unsupported --coverage `{one}`; expected `snapshot` or `continuing`"
                        ),
                        PARTY_FIX,
                    )
                })?,
                _ => return Err(usage("--coverage is given at most once", PARTY_FIX)),
            };
            let purpose = args
                .flag("--purpose")
                .or_else(|| args.flag("--description").filter(|d| !d.trim().is_empty()))
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .ok_or_else(|| {
                    usage(
                        "--scope party:<code|vid> requires an explicit authorized --purpose <text>",
                        PARTY_FIX,
                    )
                })?
                .to_string();
            if let Some(branch) = args.flag("--branch")
                && branch != "trunk"
            {
                return Err(Fail::Refusal(fa_journal::refusal::Refusal::new(
                    fa_journal::refusal::code::LEGAL_HOLD_SUBJECT,
                    fa_journal::refusal::exit::REFUSAL,
                    format!("party holds are supported only on trunk, not branch `{branch}`"),
                    "plan §8.5 (legal holds govern committed trunk records in one book and branch)",
                    "omit --branch or pass --branch trunk when placing a legal hold",
                )));
            }
            let source_known_at = parse_hold_known_at(args, PARTY_FIX)?;
            return Ok(Some(fa_journal::HoldReach::Party(
                fa_journal::PartyHoldSpec {
                    selector: selector.to_string(),
                    coverage,
                    purpose,
                    source_known_at,
                    branch_id: fa_model::Id128::TRUNK,
                },
            )));
        }
        [other] => {
            return Err(usage(
                format!(
                    "unsupported legal-hold --scope `{other}`; expected `book` or `party:<code|vid>` (never silently widened)"
                ),
                PARTY_FIX,
            ));
        }
        _ => {
            return Err(usage("--scope is given at most once", PARTY_FIX));
        }
    }
    match args.flag_all("--through").as_slice() {
        [] => Ok(None),
        ["HEAD"] => Ok(Some(fa_journal::HoldReach::ThroughHead)),
        [seq] => seq
            .parse::<u64>()
            .map(|n| Some(fa_journal::HoldReach::Through(CommitSeq(n))))
            .map_err(|_| {
                usage(
                    format!("--through `{seq}` is neither HEAD nor a commit sequence"),
                    BOOK_FIX,
                )
            }),
        _ => Err(usage("a hold takes one --through", BOOK_FIX)),
    }
}

fn party_hold_summary_json(p: &fa_journal::PartyHoldSummary) -> Json {
    obj(vec![
        ("rule_version", Json::Int(i128::from(p.rule_version))),
        ("rule_name", s(fa_journal::PARTY_HOLD_RULE_NAME)),
        ("party_vid", s(format!("{:032x}", p.party_vid.0))),
        ("party_code", s(&p.party_code)),
        (
            "branch",
            if p.branch_id == fa_model::Id128::TRUNK {
                s("trunk")
            } else {
                s(hex(&p.branch_id.0))
            },
        ),
        ("coverage", s(p.coverage.name())),
        (
            "source_known_at",
            Json::Int(i128::from(p.source_known_at.0)),
        ),
        ("purpose", s(&p.purpose)),
        ("closure_digest", s(hex(&p.closure_digest))),
    ])
}

fn party_hold_scope_json(p: &fa_journal::PartyHoldScope) -> Json {
    party_hold_summary_json(&fa_journal::PartyHoldSummary::from(p))
}

fn party_hold_workpaper_sections_json(wp: &fa::PartyHoldWorkpaper) -> (Json, Json, Json) {
    let rr = &wp.reach_rule;
    let paths_json = Json::Arr(
        rr.paths
            .iter()
            .map(|p| {
                obj(vec![
                    ("subject_vid", s(format!("{:032x}", p.subject_vid.0))),
                    ("subject_kind", s(&p.subject_kind)),
                    (
                        "steps",
                        Json::Arr(
                            p.steps
                                .iter()
                                .map(|st| {
                                    obj(vec![
                                        ("relation", s(&st.relation)),
                                        ("from_vid", s(format!("{:032x}", st.from_vid.0))),
                                        ("to_vid", s(format!("{:032x}", st.to_vid.0))),
                                        ("detail", s(&st.detail)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect(),
    );
    let reach_rule = obj(vec![
        ("hold_vid", s(format!("{:032x}", rr.hold_vid.0))),
        ("rule_version", Json::Int(i128::from(rr.rule_version))),
        ("rule_name", s(&rr.rule_name)),
        ("authority", s(hex(&rr.authority_oid.0))),
        ("authorized_purpose", s(&rr.authorized_purpose)),
        ("party_vid", s(format!("{:032x}", rr.party_vid.0))),
        ("party_code", s(&rr.party_code)),
        (
            "branch",
            if rr.branch_id == fa_model::Id128::TRUNK {
                s("trunk")
            } else {
                s(hex(&rr.branch_id.0))
            },
        ),
        ("coverage", s(rr.coverage.name())),
        ("placed_at", Json::Int(i128::from(rr.placed_at.0))),
        (
            "source_known_at",
            Json::Int(i128::from(rr.source_known_at.0)),
        ),
        (
            "closure_evaluated_at",
            Json::Int(i128::from(rr.closure_evaluated_at.0)),
        ),
        ("evaluated_at", Json::Int(i128::from(rr.evaluated_at.0))),
        ("active", Json::Bool(rr.active)),
        (
            "release_vid",
            rr.release_vid
                .map_or(Json::Null, |v| s(format!("{:032x}", v.0))),
        ),
        ("released_at", seq_or_null(rr.released_at)),
        ("closure_digest", s(hex(&rr.closure_digest))),
        ("paths", paths_json),
    ]);

    let of = &wp.observed_facts;
    let subjects_json = Json::Arr(
        of.subjects
            .iter()
            .map(|sub| {
                obj(vec![
                    ("vid", s(format!("{:032x}", sub.vid.0))),
                    ("kind", s(&sub.kind)),
                    ("recorded_at", Json::Int(i128::from(sub.recorded_at.0))),
                    ("digest", s(hex(&sub.digest))),
                    (
                        "document_oid",
                        sub.document_oid.map_or(Json::Null, |o| s(hex(&o.0))),
                    ),
                    (
                        "document_kind",
                        sub.document_kind.as_deref().map_or(Json::Null, s),
                    ),
                    ("governed_redaction", Json::Bool(sub.governed_redaction)),
                    (
                        "active_holds",
                        Json::Arr(
                            sub.active_holds
                                .iter()
                                .map(|h| s(format!("{:032x}", h.0)))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect(),
    );
    let legs_json = Json::Arr(of.legs.iter().map(|l| s(format!("{:032x}", l.0))).collect());
    let bank_lines_json = Json::Arr(
        of.bank_lines
            .iter()
            .map(|bl| {
                obj(vec![
                    ("match_vid", s(format!("{:032x}", bl.match_vid.0))),
                    ("statement_oid", s(hex(&bl.statement_oid.0))),
                    ("statement_vid", s(format!("{:032x}", bl.statement_vid.0))),
                    ("line_document_oid", s(hex(&bl.line_document_oid.0))),
                    ("bank_line_oid", s(hex(&bl.bank_line_oid.0))),
                    ("line_ordinal", Json::Int(i128::from(bl.line_ordinal))),
                    ("entry_vid", s(format!("{:032x}", bl.entry_vid.0))),
                    ("leg_vid", s(format!("{:032x}", bl.leg_vid.0))),
                    ("leg_ordinal", Json::Int(i128::from(bl.leg_ordinal))),
                ])
            })
            .collect(),
    );
    let access_trail_json = Json::Arr(
        of.access_trail
            .iter()
            .map(|ev| {
                obj(vec![
                    ("event_vid", s(format!("{:032x}", ev.event_vid.0))),
                    ("event_digest", s(hex(&ev.event_digest))),
                    ("principal", s(format!("{:032x}", ev.principal.0))),
                    ("principal_name", s(&ev.principal_name)),
                    ("ops", Json::Arr(ev.ops.iter().map(s).collect())),
                    ("command", s(&ev.command)),
                    ("request_digest", s(hex(&ev.request_digest))),
                    ("observed_at", Json::Int(i128::from(ev.observed_at.0))),
                    ("recorded_at", Json::Int(i128::from(ev.recorded_at.0))),
                ])
            })
            .collect(),
    );
    let observed_facts = obj(vec![
        ("subject_count", Json::Int(of.subjects.len() as i128)),
        ("subjects", subjects_json),
        ("legs", legs_json),
        ("bank_lines", bank_lines_json),
        ("access_trail", access_trail_json),
    ]);

    let interp = &wp.interpretation;
    let interpretation = obj(vec![
        (
            "investigator_note",
            interp.investigator_note.as_deref().map_or(Json::Null, s),
        ),
        ("claim", s(&interp.claim)),
        (
            "not_judged",
            Json::Arr(interp.not_judged.iter().map(s).collect()),
        ),
    ]);
    (reach_rule, observed_facts, interpretation)
}

/// `proposal` as an intent to plan, carrying no approval.
fn unapproved(proposal: EntryPayload) -> Result<PostIntent, Fail> {
    PostIntent::new(proposal, Vec::new()).map_err(|e| {
        usage(
            format!("cannot plan this entry: {e}"),
            "check the entry intent",
        )
    })
}

fn attest_doc(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(2).map(String::as_str) {
        Some("review") => {
            let oid_text = args
                .positional
                .get(3)
                .map(String::as_str)
                .or_else(|| args.flag("--document"))
                .ok_or_else(|| {
                    usage(
                        "`fa attest review` needs a document oid",
                        "fa attest review <oid> [--against <oid>]... --book <dir> --json",
                    )
                })?;
            let document = Oid(hex32(oid_text, "document oid")?);
            let mut against = Vec::new();
            for a in args.flag_all("--against") {
                against.push(Oid(hex32(a, "--against")?));
            }
            against.sort();
            let routed = ctx.routed_through_daemon();
            let capability = ctx.capability(args, &["approve"])?;
            let mut key = None;
            let mut book = ctx.books.open_admitted(args, |book| {
                fa_policy::admit(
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
            let attested = book.record_review(&capability, &document, against)??;
            ctx.out.at_book(&book)?;
            let vid_hex = format!("{:032x}", attested.vid.0);
            let subj_hex = hex(&document.0);
            ctx.out.event(
                "attestation_recorded",
                vec![
                    ("attestation_vid", s(&vid_hex)),
                    ("claim", s("Reviewed")),
                    ("subject", s(&subj_hex)),
                    ("signed_digest", s(hex(&attested.signed_digest))),
                    ("recorded_at", Json::Int(i128::from(attested.recorded_at.0))),
                    ("already_recorded", Json::Bool(attested.already_recorded)),
                    ("holds", Json::Null),
                ],
                &format!(
                    "recorded Reviewed attestation {vid_hex} for document {subj_hex} at {}",
                    attested.recorded_at.0
                ),
            );
            Ok(())
        }
        Some(kind @ ("confirmed" | "represented")) => {
            let example = if kind == "confirmed" {
                "fa document attest confirmed <oid> --party <code> --balance \"<amount> <UNIT>\" --as-of YYYY-MM-DD --book <dir> --json"
            } else {
                "fa document attest represented <oid> --claim <text>... --as-of YYYY-MM-DD --book <dir> --json"
            };
            let oid_text = args
                .positional
                .get(3)
                .map(String::as_str)
                .or_else(|| args.flag("--document"))
                .ok_or_else(|| {
                    usage(
                        format!("`fa document attest {kind}` needs a document oid"),
                        example,
                    )
                })?;
            let document = Oid(hex32(oid_text, "document oid")?);
            let as_of_text = args.require("--as-of", "YYYY-MM-DD")?;
            let as_of = fa_time::DateDay::parse(as_of_text)
                .map_err(|e| usage(format!("--as-of `{as_of_text}`: {e}"), example))?;
            let routed = ctx.routed_through_daemon();
            let (attested, claim) = if kind == "confirmed" {
                let capability = ctx.capability(args, &["produce"])?;
                let mut key = None;
                let mut party = None;
                let mut balance = None;
                let mut book = ctx.books.open_admitted(args, |book| {
                    fa_policy::admit(
                        &capability,
                        &fa_policy::Intent {
                            principal: capability.holder(),
                            trunk: true,
                            op: fa_policy::Op::Produce,
                            book: book.context().book_id,
                            legs: &[],
                        },
                    )
                    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                    book.admit_current(&capability)??;
                    key = crate::principal::load_principal_key_from_files(
                        &ctx.files,
                        routed,
                        args,
                        "--sign-key",
                    )?;
                    let party_code = args.require("--party", "the confirming party's code")?;
                    let balance_text = args.require("--balance", "\"<amount> <UNIT>\"")?;
                    balance = Some(
                        fa_journal::parse_amount_on(
                            &book.context().units,
                            book.unit_cutovers(),
                            balance_text,
                            as_of,
                        )
                        .map_err(|e| usage(format!("--balance `{balance_text}`: {e}"), example))?,
                    );
                    party = Some(party_code);
                    Ok(())
                })?;
                crate::principal::sign_with(&mut book, key);
                let party = party.ok_or_else(|| {
                    Fail::Internal("confirming party missing after admission".into())
                })?;
                let balance = balance.ok_or_else(|| {
                    Fail::Internal("confirmed balance missing after admission".into())
                })?;
                let by_party = fa_model::party_vid(book.context().book_id, party);
                let attested =
                    book.record_confirmation(&capability, &document, by_party, balance, as_of)??;
                ctx.out.at_book(&book)?;
                (attested, "Confirmed")
            } else {
                let claims: Vec<String> = args
                    .flag_all("--claim")
                    .into_iter()
                    .map(str::to_string)
                    .collect();
                if claims.is_empty() {
                    return Err(usage(
                        "a representation states at least one --claim <text>",
                        example,
                    ));
                }
                let capability = ctx.capability(args, &["approve"])?;
                let mut key = None;
                let mut book = ctx.books.open_admitted(args, |book| {
                    fa_policy::admit(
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
                let attested =
                    book.record_representation(&capability, &document, &claims, as_of)??;
                ctx.out.at_book(&book)?;
                (attested, "Represented")
            };
            let vid_hex = format!("{:032x}", attested.vid.0);
            let subj_hex = hex(&document.0);
            ctx.out.event(
                "attestation_recorded",
                vec![
                    ("attestation_vid", s(&vid_hex)),
                    ("claim", s(claim)),
                    ("subject", s(&subj_hex)),
                    ("signed_digest", s(hex(&attested.signed_digest))),
                    ("recorded_at", Json::Int(i128::from(attested.recorded_at.0))),
                    ("already_recorded", Json::Bool(attested.already_recorded)),
                    ("holds", Json::Null),
                ],
                &format!(
                    "recorded {claim} attestation {vid_hex} for document {subj_hex} at {}",
                    attested.recorded_at.0
                ),
            );
            Ok(())
        }
        Some("manual") => {
            // `--review` restores the sealed proposal `fa post --review-only |
            // --review-out` retained, so the assertion binds the same
            // proposal_digest an approval binds (fa-kokk); `--intent` seals a
            // fresh proposal of its own.
            let review_mode = args.flag("--review").is_some();
            let intent_path = if review_mode {
                for flag in ["--intent", "--plan-out", "--allow-duplicate"] {
                    if args.flag(flag).is_some() {
                        return Err(usage(
                            format!(
                                "a restored review supplies the complete unchanged proposal; it takes no {flag}"
                            ),
                            MANUAL_REVIEW_EXAMPLE,
                        ));
                    }
                }
                None
            } else if args.flag("--digest").is_some() {
                return Err(usage(
                    "--digest names a review; it requires --review",
                    MANUAL_REVIEW_EXAMPLE,
                ));
            } else {
                Some(args.require("--intent", "entry.json (or - for stdin)")?)
            };
            let reason_text = args.require("--reason", "NoDocumentIssued")?;
            let statement = args.require(
                "--statement",
                "\"bank fee shown only on statement; no separate invoice issued\"",
            )?;
            let reasons = ReasonCodes::embedded()
                .map_err(|e| Fail::Internal(format!("reason_codes.toml: {e}")))?;
            let reason_code = if let Ok(code) = reason_text.parse::<u16>() {
                code
            } else {
                reasons
                    .rows
                    .iter()
                    .find(|r| r.scope == "manual_assertion" && r.name == reason_text)
                    .map(|r| r.code)
                    .ok_or_else(|| {
                        usage(
                            format!("manual assertion reason `{reason_text}` is not registered"),
                            format!("one of: {}", reasons.listing("manual_assertion")),
                        )
                    })?
            };
            let routed = ctx.routed_through_daemon();
            let (mut book, proposal, capability, key, plan_out) = if review_mode {
                let capability = ctx.capability(args, &["post"])?;
                if capability.profile() == fa_policy::Profile::Agent {
                    return Err(Fail::Refusal(fa_journal::policy::refusal(
                        &fa_policy::Denial::AgentOnTrunk,
                    )));
                }
                fa_policy::require(
                    &capability,
                    fa_policy::Op::Post,
                    "recording a manual assertion",
                )
                .and_then(|()| fa_policy::admit_direct_write(&capability))
                .and_then(|()| {
                    fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None)
                })
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                ctx.books.admit_current_before_input(args, &capability)?;
                let review = restore_post_review(ctx, args)?;
                let capability = review_capability(ctx, args, &review, capability)?;
                let with_read = ctx.capability(args, &["read", "post"])?;
                let mut key = None;
                let book = ctx.books.open_admitted(args, |book| {
                    fa_policy::admit(
                        &capability,
                        &fa_policy::Intent {
                            principal: capability.holder(),
                            trunk: true,
                            op: fa_policy::Op::Post,
                            book: book.context().book_id,
                            legs: &[],
                        },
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
                // What `fa post --review` would refuse gets no assertion. That
                // command compares a balancing entry by the amount it asks for.
                let compared = fa_journal::limit::request_form(review.proposal())
                    .map_err(BookError::Kernel)?
                    .unwrap_or_else(|| review.proposal().clone());
                check_similar_to_review(&ctx.out, &book, &compared, &with_read, false)?;
                (book, review.proposal().clone(), capability, key, None)
            } else {
                let intent_path = intent_path.expect("non-review mode requires --intent");
                if let Some(authority) = ctx.authority().cloned() {
                    let cap = authority.capability();
                    if cap.profile() == fa_policy::Profile::Agent {
                        return Err(Fail::Refusal(fa_journal::policy::refusal(
                            &fa_policy::Denial::AgentOnTrunk,
                        )));
                    }
                    fa_policy::require(cap, fa_policy::Op::Post, "recording a manual assertion")
                        .and_then(|()| fa_policy::admit_direct_write(cap))
                        .and_then(|()| {
                            fa_policy::reach(cap, &fa_policy::Reach::whole_book(true), None)
                        })
                        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                    ctx.books.admit_current_before_input(args, cap)?;
                }
                let who = ctx.principal(args);
                let text = ctx.files.read_text(intent_path)?;
                let doc = parse_json(intent_path, &text)?;
                let capability = ctx.capability(args, crate::fx::posting_ops(&doc))?;
                let with_read = ctx.capability(args, &["read", "post"])?;
                let mut key = None;
                let mut book = ctx.books.open_admitted(args, |book| {
                    crate::fx::admit_intent_sources(book, &capability, &doc)?;
                    key = crate::principal::load_principal_key_from_files(
                        &ctx.files,
                        routed,
                        args,
                        "--sign-key",
                    )?;
                    Ok(())
                })?;
                let capability = if crate::fx::transfers_carrying_value(&book, &doc) {
                    with_read.clone()
                } else {
                    capability
                };
                // Each preparation seals the description afresh, so no later
                // `fa post --intent` has the digest this assertion binds: the
                // journal takes the assertion only when a new plan file will
                // keep the proposal.
                let Some(plan_out) = args
                    .flag("--plan-out")
                    .filter(|path| !path.is_empty() && *path != "-")
                else {
                    return Err(usage(
                        "a ManualAssertion supports only the sealed proposal it is recorded over, and every new preparation of this intent seals another; without a --plan-out file nothing would keep this one, so nothing was recorded",
                        MANUAL_INTENT_EXAMPLE,
                    ));
                };
                let proposal = build_proposal_from_intent(
                    &ctx.out,
                    &mut book,
                    args,
                    &doc,
                    who,
                    capability.clone(),
                )?;
                // An assertion says that no document exists, so an intent that
                // the book plans on its own documents gets none. A rate shows
                // what the money was worth, not that the transaction happened.
                let documented = proposal
                    .evidence
                    .iter()
                    .any(|cited| cited.role != fa_journal::RATE_EVIDENCE_ROLE);
                if documented
                    && book
                        .plan(unapproved(proposal.clone())?, &capability)?
                        .is_ok()
                {
                    return Err(usage(
                        "the documents this entry cites already meet its evidence minimum, so it needs no ManualAssertion; nothing was recorded",
                        "fa post --intent <entry.json> --json, with the same --evidence",
                    ));
                }
                // `fa commit --plan` only warns of a similar entry, so whoever
                // has to say why this one is separate says it here, before the
                // assertion is written.
                check_similar_entries(
                    &ctx.out,
                    &book,
                    duplicate_reason(args, &doc)?.as_deref(),
                    &proposal,
                    &with_read,
                    &[],
                    false,
                )?;
                (book, proposal, capability, key, Some(plan_out))
            };
            let proposal_digest = proposal
                .proposal_digest()
                .map_err(fa_journal::KernelError::Model)
                .map_err(BookError::Kernel)?;
            crate::principal::sign_with(&mut book, key);
            // A journaled assertion stays, so what would refuse the entry it
            // supports, or the file that carries it, is met before the write.
            // A sealed review may still lack what its `fa post --review`
            // brings: the approvals, the right to post in a closed month, the
            // amount a balancing leg then moves. The kernel stops there, and
            // judges the accounts and limits behind it only at that post.
            let moves_later = review_mode
                && fa_journal::limit::request_form(&proposal)
                    .map_err(BookError::Kernel)?
                    .is_some();
            if !moves_later
                && let Err(mut refusal) = book.rehearse_manual_assertion(
                    &capability,
                    unapproved(proposal.clone())?,
                    reason_code,
                    statement,
                )?
            {
                let wants_approval = refusal.code == fa_journal::refusal::code::APPROVALS;
                let wants_right = refusal.code == fa_journal::refusal::code::CAPABILITY;
                if !review_mode {
                    if wants_approval {
                        refusal.fix = ASSERT_OVER_REVIEW.to_string();
                    }
                    return Err(refusal.into());
                }
                if !wants_approval && !wants_right {
                    return Err(refusal.into());
                }
            }
            let plan_file = plan_out
                .map(|path| NewOutputFile::open_new(&ctx.files, path, "plan", "--plan-out"))
                .transpose()?;
            let attested =
                book.record_manual_assertion(&capability, &proposal, reason_code, statement)??;
            if let Some(file) = plan_file {
                let plan = book.plan(unapproved(proposal)?, &capability)??;
                let bytes = plan
                    .canonical_bytes()
                    .map_err(|e| Fail::Internal(format!("plan encode: {e}")))?;
                file.finish(&bytes)?;
            }
            ctx.out.at_book(&book)?;
            let vid_hex = format!("{:032x}", attested.vid.0);
            let subj_hex = hex(&proposal_digest);
            let (next, actions) = if review_mode {
                (
                    "Post the same review with fa post --review <file|hex> --digest <review_digest>, and --approval <vid> where the policy asks for one; the kernel finds this assertion itself.".to_string(),
                    Vec::new(),
                )
            } else {
                let commit = commit_plan_command(&ctx.out, args, &capability);
                (
                    format!("The entry is not posted yet. Commit the plan that carries it: {commit}"),
                    vec![(
                        commit,
                        "post the entry this assertion supports; a new `fa post --intent` would seal another proposal, which it does not cover".to_string(),
                    )],
                )
            };
            ctx.out.event_with_actions(
                "attestation_recorded",
                vec![
                    ("attestation_vid", s(&vid_hex)),
                    ("claim", s("ManualAssertion")),
                    ("subject", s(&subj_hex)),
                    ("signed_digest", s(hex(&attested.signed_digest))),
                    ("recorded_at", Json::Int(i128::from(attested.recorded_at.0))),
                    ("already_recorded", Json::Bool(attested.already_recorded)),
                    ("holds", Json::Null),
                ],
                &format!(
                    "recorded ManualAssertion attestation {vid_hex} for proposal {subj_hex} at {}\n{next}",
                    attested.recorded_at.0,
                ),
                &actions,
            );
            Ok(())
        }
        Some("register-equals") => {
            if let Some(vid_text) = args
                .positional
                .get(3)
                .map(String::as_str)
                .or_else(|| args.flag("--attestation"))
            {
                let vid = parse_vid_arg(vid_text, "attestation vid")?;
                let who = ctx.principal(args);
                let cap = ctx.capability(args, &["read"])?;
                let book = ctx
                    .books
                    .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
                let Some(checked) = book.assertion_holds(&cap, vid)?? else {
                    return Err(usage(
                        format!(
                            "no ClosingBalance or RegisterEquals attestation {:032x} in this book",
                            vid.0
                        ),
                        "pass the attestation_vid printed by `fa assert-balance` or `fa attest register-equals --account ...`",
                    ));
                };
                ctx.out.at_book(&book)?;
                let vid_hex = format!("{:032x}", vid.0);
                let (subject, states) = assertion_words(&book, &checked.claim)?;
                ctx.out.event(
                    "attestation_recorded",
                    vec![
                        ("attestation_vid", s(&vid_hex)),
                        ("claim", s(checked.claim.name())),
                        ("subject", s(&subject)),
                        ("signed_digest", Json::Null),
                        ("recorded_at", Json::Int(i128::from(book.head(&cap)??.0))),
                        ("already_recorded", Json::Bool(true)),
                        ("holds", Json::Bool(checked.holds)),
                    ],
                    &format!(
                        "{} attestation {vid_hex}: {states} (holds = {})",
                        checked.claim.name(),
                        checked.holds
                    ),
                );
                return Ok(());
            }
            let account_code = args.require("--account", "1000")?;
            let period = args.require("--period", "FY2026-P03")?.to_string();
            let entity = args.flag("--entity").map(str::to_string);
            let known_at = head_or_seq(args)?;
            let evidence = sorted_evidence(args)?;
            let routed = ctx.routed_through_daemon();
            let capability = ctx.capability(args, &["reconcile"])?;
            // Authority precedes observation: the record law's admission,
            // decided from the capability alone, runs before the key file is
            // read, the unit looked up, or the cell evaluated, and input
            // validation precedes committing an AccessEvent.
            let mut key = None;
            let mut unit_id = None;
            let mut book = ctx.books.open_admitted(args, |book| {
                admit_reconciler(book, &capability)?;
                key = crate::principal::load_principal_key_from_files(
                    &ctx.files,
                    routed,
                    args,
                    "--sign-key",
                )?;
                unit_id = Some(match args.flag("--unit") {
                    Some(u) => {
                        book.context()
                            .units
                            .lookup(u)
                            .ok_or_else(|| usage(format!("unknown unit `{u}`"), "--unit USD"))?
                            .0
                    }
                    None => book.base_unit().0,
                });
                Ok(())
            })?;
            let unit_id = unit_id.ok_or_else(|| {
                Fail::Internal("reconciliation unit missing after admission".into())
            })?;
            let cell = fa::EntityCellKey {
                account: account_vid(book.context().book_id, account_code),
                unit_id,
                period,
                entity,
            };
            let claim = book.evaluate_register_equals(&capability, &cell, known_at)??;
            crate::principal::sign_with(&mut book, key);
            let attested = book.record_register_equals(&capability, &claim, evidence)??;
            report_assertion(&ctx.out, &book, &capability, &attested)
        }
        other => Err(usage(
            format!(
                "`fa attest` needs `review`, `manual`, or `register-equals`{}",
                other.map_or_else(String::new, |o| format!(" (got `{o}`)"))
            ),
            "fa attest review|manual|register-equals ...",
        )),
    }
}

/// The balance-assertion authority (plan §9.4): the capability is current
/// (not expired or revoked, its books caveat admits this book, as `open`
/// checks for a bound session), and fa-journal's `admit_reconciler` admits
/// it (the holder's own, with `reconcile`, not an Agent's on trunk). The
/// record law decides both again before its refold.
fn admit_reconciler(book: &mut fa::Book, capability: &fa::Capability) -> Result<(), Fail> {
    book.admit_current(capability)??;
    fa_journal::attestation::admit_reconciler(capability, book.context().book_id)
        .map_err(Fail::Refusal)
}

/// `--as-known-at HEAD|<seq>`: `None` is the head.
fn head_or_seq(args: &Args) -> Result<Option<CommitSeq>, Fail> {
    match args.flag("--as-known-at") {
        None | Some("HEAD") => Ok(None),
        Some(raw) => raw.parse::<u64>().map(|n| Some(CommitSeq(n))).map_err(|_| {
            usage(
                format!("--as-known-at `{raw}` must be a CommitSeq or HEAD"),
                "--as-known-at HEAD",
            )
        }),
    }
}

/// The `--evidence <oid>` citations, sorted.
fn sorted_evidence(args: &Args) -> Result<Vec<Oid>, Fail> {
    let mut evidence = Vec::new();
    for e in args.flag_all("--evidence") {
        evidence.push(Oid(hex32(e, "--evidence")?));
    }
    evidence.sort();
    Ok(evidence)
}

/// A balance assertion's subject (its cell's digest) and what it states: a
/// balance at the end of a day, or one period's movement.
fn assertion_words(
    book: &fa::Book,
    claim: &fa_journal::AttestationClaim,
) -> Result<(String, String), Fail> {
    use fa_journal::AttestationClaim;
    let shown = |unit, mantissa| book.context().shown(unit, mantissa);
    match claim {
        AttestationClaim::ClosingBalance(c) => Ok((
            hex(&c.cell_digest()),
            format!(
                "a balance of {} at the end of {}",
                shown(c.balance.unit, c.balance.mantissa),
                c.as_of_effective
            ),
        )),
        AttestationClaim::RegisterEquals(c) => Ok((
            hex(&c.cell_digest()),
            format!(
                "a movement of {} in {}",
                shown(fa_money::UnitId(c.unit_id), c.mantissa),
                c.period
            ),
        )),
        other => Err(Fail::Internal(format!(
            "a {} is not a balance assertion",
            other.name()
        ))),
    }
}

/// Re-check a balance assertion just recorded, and report it.
fn report_assertion(
    out: &crate::cli::Out,
    book: &fa::Book,
    capability: &fa_journal::Capability,
    attested: &fa_journal::Attested,
) -> Result<(), Fail> {
    let checked = book
        .assertion_holds(capability, attested.vid)??
        .ok_or_else(|| Fail::Internal("a recorded balance assertion is missing".into()))?;
    out.at_book(book)?;
    let vid_hex = format!("{:032x}", attested.vid.0);
    let (subject, states) = assertion_words(book, &checked.claim)?;
    let (claim, holds) = (checked.claim.name(), checked.holds);
    out.event(
        "attestation_recorded",
        vec![
            ("attestation_vid", s(&vid_hex)),
            ("claim", s(claim)),
            ("subject", s(&subject)),
            ("signed_digest", s(hex(&attested.signed_digest))),
            ("recorded_at", Json::Int(i128::from(attested.recorded_at.0))),
            ("already_recorded", Json::Bool(attested.already_recorded)),
            ("holds", Json::Bool(holds)),
        ],
        &format!(
            "recorded {claim} attestation {vid_hex} at {}: {states} (holds = {holds})",
            attested.recorded_at.0
        ),
    );
    Ok(())
}

/// `fa assert-balance --account <code> --period <code> --balance "<amount>
/// <UNIT>" [--activity] [--entity <id>] [--evidence <oid>]...
/// [--as-known-at HEAD|<seq>]` (plan §9.4, Appendix B AssertBalance):
/// plain-text accounting's balance assertion as an attestation. The asserted
/// amount is the net, debits minus credits, that `fa tb --period` shows for
/// the account: its balance at the end of the period's last day. With
/// `--activity` it is what `fa tb --period --activity` shows: the net of the
/// period's own postings. The book is folded again: an assertion equal to the
/// fold is recorded, and any other is refused (FA-REF-140, exit 3) naming
/// both amounts. Nothing is written for a false assertion.
pub(crate) fn assert_balance_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const FIX: &str = "fa assert-balance --account 1000 --period FY2026-P03 --balance \"-1500.00 USD\" [--evidence <oid>]... --book <dir> --json";
    if args.positional.len() != 1 {
        return Err(usage("assert-balance takes no positional argument", FIX));
    }
    let account_code = args.require("--account", "1000")?;
    let period = args.require("--period", "FY2026-P03")?.to_string();
    let balance_text = args.require("--balance", "\"<amount> <UNIT>\"")?;
    let entity = args.flag("--entity").map(str::to_string);
    let known_at = head_or_seq(args)?;
    let evidence = sorted_evidence(args)?;
    let routed = ctx.routed_through_daemon();
    let capability = ctx.capability(args, &["reconcile"])?;
    // Admitted before the key file is read, the balance is parsed, or the cell
    // evaluated; key loading and balance parsing precede committing an AccessEvent.
    let mut key = None;
    let mut balance = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_reconciler(book, &capability)?;
        key = crate::principal::load_principal_key_from_files(
            &ctx.files,
            routed,
            args,
            "--sign-key",
        )?;
        let hist_units = known_at.map(|seq| crate::cli::units_at_known_at(book, seq));
        let unit_registry = hist_units.as_deref().unwrap_or(&book.context().units);
        balance = Some(
            fa_money::Amount::parse(balance_text, unit_registry)
                .map_err(|e| usage(format!("--balance `{balance_text}`: {e}"), FIX))?,
        );
        Ok(())
    })?;
    let balance =
        balance.ok_or_else(|| Fail::Internal("asserted balance missing after admission".into()))?;
    let account = account_vid(book.context().book_id, account_code);
    let attested = if args.switch("--activity") {
        let cell = fa::EntityCellKey {
            account,
            unit_id: balance.unit.0,
            period,
            entity,
        };
        let mut claim = book.evaluate_register_equals(&capability, &cell, known_at)??;
        claim.amount = balance;
        crate::principal::sign_with(&mut book, key);
        book.record_register_equals(&capability, &claim, evidence)??
    } else {
        let mut claim = book.evaluate_closing_balance(
            &capability,
            account,
            balance.unit,
            entity.as_deref(),
            &period,
            known_at,
        )??;
        claim.balance = balance;
        crate::principal::sign_with(&mut book, key);
        book.record_closing_balance(&capability, &claim, evidence)??
    };
    report_assertion(&ctx.out, &book, &capability, &attested)
}

fn parse_intake_source(raw: Option<&str>, who: VId) -> fa_model::IntakeSource {
    match raw {
        None | Some("Connector") | Some("fa-import") => fa_model::IntakeSource::Connector {
            name: "fa-import".to_string(),
            version: "1".to_string(),
        },
        Some("Upload") => fa_model::IntakeSource::Upload { principal: who },
        Some(s) if s.starts_with("Connector:") => {
            let rest = &s["Connector:".len()..];
            let (name, version) = rest.split_once(':').unwrap_or((rest, "1"));
            fa_model::IntakeSource::Connector {
                name: name.to_string(),
                version: version.to_string(),
            }
        }
        Some("Email") => fa_model::IntakeSource::Email {
            message_id: String::new(),
        },
        Some(s) if s.starts_with("Email:") => fa_model::IntakeSource::Email {
            message_id: s["Email:".len()..].to_string(),
        },
        Some("Scan") => fa_model::IntakeSource::Scan {
            device: "scanner".to_string(),
        },
        Some(s) if s.starts_with("Scan:") => fa_model::IntakeSource::Scan {
            device: s["Scan:".len()..].to_string(),
        },
        Some(other) => fa_model::IntakeSource::Connector {
            name: other.to_string(),
            version: "1".to_string(),
        },
    }
}

fn import_doc(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(2).map(String::as_str) {
        Some("run") => {
            let policy = policy()?;
            let kind_name = args.flag("--kind").unwrap_or("Other");
            let kind = policy.kind_by_name(kind_name).ok_or_else(|| {
                let names: Vec<&str> = policy.kinds.iter().map(|k| k.name.as_str()).collect();
                named("document kind", kind_name, &names)
            })?;
            let explicit_grade = match args.flag("--grade") {
                Some(grade_name) => Some(policy.grade_by_name(grade_name).ok_or_else(|| {
                    let names: Vec<&str> = policy.grades.iter().map(|g| g.name.as_str()).collect();
                    named("provenance grade", grade_name, &names)
                })?),
                None => None,
            };
            let mime = args.flag("--mime").unwrap_or("application/octet-stream");
            // The run is undated: without a date it stores day zero, as the
            // other undated controls do, never a day that looks chosen.
            let date = match args.flag("--date").or_else(|| args.flag("--effective")) {
                Some(day) => DateDay::parse(day).map_err(|e| {
                    usage(format!("invalid date `{day}`: {e}"), "--date YYYY-MM-DD")
                })?,
                None => DateDay(0),
            };
            let description = args.flag("--description").unwrap_or("import run");
            let mut paths: Vec<&str> = args.flag_all("--file");
            paths.extend(args.positional.iter().skip(3).map(String::as_str));
            if paths.is_empty() {
                return Err(usage(
                    "`fa import run` needs at least one --file <path> (or - for stdin)",
                    "fa import run --source Connector --file invoice.pdf --book <dir> --json",
                ));
            }
            crate::intake::validate_documents(&paths)?;
            let who = ctx.principal(args);
            let capability = ctx.capability(args, &["post"])?;
            let (source, grade) = if ctx.authority().is_some() {
                crate::intake_provenance::session_import(
                    &policy,
                    &capability,
                    args.flag("--source"),
                    explicit_grade.map(|grade| grade.tag),
                )?
            } else {
                // The labelled embedded-owner route retains its conservative
                // default and registered source assertions. Bound sessions do
                // not acquire that posture from command-line metadata.
                let grade = match explicit_grade {
                    Some(grade) => grade,
                    None => policy
                        .grade_by_name("AgentUpload")
                        .ok_or_else(|| Fail::Internal("missing AgentUpload grade".into()))?,
                };
                (parse_intake_source(args.flag("--source"), who), grade.tag)
            };
            fa_journal::custody::admit_source(&source)?;
            let mut book = ctx.books.open_admitted(args, |book| {
                book.preflight_intake(&capability, fa::IntakeAction::ImportRun)??;
                Ok(())
            })?;
            crate::intake_provenance::check_mime(&policy, mime)?;
            crate::intake_provenance::check_import_header(args.flag("--key"), description)?;
            let raw_bytes = crate::intake::read_documents(&ctx.files, &paths)?;
            let book_id = book.context().book_id;
            let docs: Vec<Document> = raw_bytes
                .into_iter()
                .map(|bytes| Document {
                    book_id,
                    kind: kind.tag,
                    mime: mime.to_string(),
                    grade,
                    retrieved_by: who,
                    bytes,
                })
                .collect();
            let idempotency_key: Vec<u8> = match args.flag("--key") {
                Some(k) => k.as_bytes().to_vec(),
                None => {
                    let mut oids: Vec<Oid> = docs.iter().map(Document::oid).collect();
                    oids.sort_unstable();
                    fa_journal::import::oids_root(&oids).to_vec()
                }
            };
            let recorded = book.import_run(
                &capability,
                source,
                &idempotency_key,
                date,
                description,
                docs,
            )??;
            ctx.out.at_book(&book)?;
            let run_hex = format!("{:032x}", recorded.receipt.run.0);
            let src_kind = recorded.receipt.source.kind_name();
            let root_hex = hex(&recorded.receipt.oids_root);
            let hash_hex = hex(&recorded.receipt.receipt_hash);
            let rec_arr: Vec<Json> = recorded.recorded.iter().map(|o| s(hex(&o.0))).collect();
            let held_arr: Vec<Json> = recorded.already_held.iter().map(|o| s(hex(&o.0))).collect();
            ctx.out.event(
                "import_recorded",
                vec![
                    ("run_vid", s(&run_hex)),
                    ("source_kind", s(src_kind)),
                    (
                        "document_count",
                        Json::Int(i128::from(recorded.receipt.document_count)),
                    ),
                    (
                        "byte_count",
                        Json::Int(i128::from(recorded.receipt.byte_count)),
                    ),
                    ("oids_root", s(&root_hex)),
                    ("receipt_hash", s(&hash_hex)),
                    ("recorded", Json::Arr(rec_arr)),
                    ("already_held", Json::Arr(held_arr)),
                    (
                        "recorded_at",
                        Json::Int(i128::from(recorded.receipt.recorded_at.0)),
                    ),
                    ("already_recorded", Json::Bool(recorded.already_recorded)),
                ],
                &format!(
                    "import run {run_hex} ({src_kind}, {} docs, {} bytes, receipt {hash_hex}) at {}",
                    recorded.receipt.document_count,
                    recorded.receipt.byte_count,
                    recorded.receipt.recorded_at.0
                ),
            );
            Ok(())
        }
        Some("receipt") => {
            let run_text = args
                .positional
                .get(3)
                .map(String::as_str)
                .or_else(|| args.flag("--run"))
                .ok_or_else(|| {
                    usage(
                        "`fa import receipt` needs a run vid",
                        "fa import receipt <run-vid> [--evidence <oid>]... --book <dir> --json",
                    )
                })?;
            let run_vid = parse_vid_arg(run_text, "import run vid")?;
            let who = ctx.principal(args);
            let cap = ctx.capability(args, &["read"])?;
            let cited = args.flag_all("--evidence");
            let mut oids = Vec::with_capacity(cited.len());
            for raw in cited {
                oids.push(Oid(hex32(raw, "--evidence")?));
            }
            let book = ctx
                .books
                .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
            let Some(receipt) = book.read_run(&cap, run_vid)?? else {
                return Err(usage(
                    format!("no import run {:032x} in this book", run_vid.0),
                    "pass the run_vid printed by `fa import run --json`",
                ));
            };
            let verified = if !oids.is_empty() {
                fa_journal::verify_receipt(&receipt, book.context().book_id, &oids)?;
                true
            } else {
                false
            };
            ctx.out.at_book(&book)?;
            let run_hex = format!("{:032x}", receipt.run.0);
            let src_kind = receipt.source.kind_name();
            let root_hex = hex(&receipt.oids_root);
            let hash_hex = hex(&receipt.receipt_hash);
            ctx.out.event(
                "import_receipt",
                vec![
                    ("run_vid", s(&run_hex)),
                    ("source_kind", s(src_kind)),
                    (
                        "document_count",
                        Json::Int(i128::from(receipt.document_count)),
                    ),
                    ("byte_count", Json::Int(i128::from(receipt.byte_count))),
                    ("oids_root", s(&root_hex)),
                    ("receipt_hash", s(&hash_hex)),
                    ("recorded_at", Json::Int(i128::from(receipt.recorded_at.0))),
                    ("verified", Json::Bool(verified)),
                ],
                &format!(
                    "import receipt {run_hex} ({src_kind}, {} docs, {} bytes, receipt {hash_hex}, verified={verified})",
                    receipt.document_count, receipt.byte_count
                ),
            );
            Ok(())
        }
        other => Err(usage(
            format!(
                "`fa import` needs `run` or `receipt`{}",
                other.map_or_else(String::new, |o| format!(" (got `{o}`)"))
            ),
            "fa import run|receipt ...",
        )),
    }
}

fn encode_retention_plan(
    policy: &fa_journal::RetentionPolicy,
    proposal: &fa_model::EntryPayload,
) -> Result<Vec<u8>, Fail> {
    let policy_bytes = policy
        .canonical_bytes()
        .map_err(|e| Fail::Internal(format!("retention policy encode: {e}")))?;
    let entry_bytes = proposal
        .clone()
        .seal(Vec::new(), None)
        .and_then(|e| e.encode())
        .map_err(|e| Fail::Internal(format!("retention proposal encode: {e}")))?;
    let mut w = Writer::new();
    w.fixed(RETENTION_PLAN_DOMAIN)
        .u16(RETENTION_PLAN_VERSION)
        .bytes(&policy_bytes)
        .bytes(&entry_bytes);
    w.finish()
        .map_err(|e| Fail::Internal(format!("retention plan encode: {e}")))
}

fn decode_retention_plan(
    bytes: &[u8],
) -> Result<(fa_journal::RetentionPolicy, fa_model::EntryPayload), Fail> {
    let mut r = Reader::new(bytes);
    let (policy, proposal) = (|| -> Result<
        (fa_journal::RetentionPolicy, fa_model::EntryPayload),
        fa_model::DecodeError,
    > {
        let domain: [u8; 20] = r.fixed("retention_plan.domain")?;
        if domain != *RETENTION_PLAN_DOMAIN {
            return Err(r.invalid("retention_plan.domain"));
        }
        if r.u16("retention_plan.version")? != RETENTION_PLAN_VERSION {
            return Err(r.invalid("retention_plan.version"));
        }
        let policy_bytes =
            r.bytes(fa::MAX_PLAN_BYTES, "retention_plan.policy")?.to_vec();
        let entry_bytes =
            r.bytes(fa::MAX_PLAN_BYTES, "retention_plan.proposal")?.to_vec();
        let policy = fa_journal::RetentionPolicy::decode(&policy_bytes)?;
        let entry = fa_model::Entry::decode(&entry_bytes)
            .map_err(|_| r.invalid("retention_plan.proposal"))?;
        if !entry.approvals.is_empty() || entry.plan_certificate.is_some() {
            return Err(r.invalid("retention_plan.proposal"));
        }
        Ok((policy, entry.proposal))
    })()
    .and_then(|decoded| {
        r.finish()?;
        Ok(decoded)
    })
    .map_err(|e| {
        usage(
            format!("invalid retention policy activation plan: {e}"),
            "plan first with `fa document retention activate ... --dry-run --plan-out <file>`",
        )
    })?;
    Ok((policy, proposal))
}

fn parse_retention_scope(
    args: &Args,
    ev_policy: &EvidencePolicy,
) -> Result<fa_journal::RetentionScope, Fail> {
    const FIX: &str = "fa document retention activate --authority <document_oid> (--scope book|class:<EntryClass>|kind:<Kind> | --subject <vid|oid>...) (--floor-days <N> | --floor-commits <N>) --from YYYY-MM-DD --book <dir> --json";
    let subject_flags = args.flag_all("--subject");
    let scope_flags = args.flag_all("--scope");
    if !subject_flags.is_empty() && !scope_flags.is_empty() {
        return Err(usage(
            "a retention policy names either `--scope book|class:<Class>|kind:<Kind>` or `--subject <vid|oid>...`, not both",
            FIX,
        ));
    }
    if !subject_flags.is_empty() {
        let mut subjects = Vec::with_capacity(subject_flags.len());
        for s_flag in subject_flags {
            subjects.push(parse_subject_vid(s_flag, "--subject")?);
        }
        subjects.sort_by_key(|v| v.0);
        subjects.dedup();
        return Ok(fa_journal::RetentionScope::Subjects(subjects));
    }
    let [spec] = scope_flags.as_slice() else {
        return Err(usage(
            "`fa document retention activate` requires exactly one `--scope book|class:<EntryClass>|kind:<Kind>` or at least one `--subject <vid|oid>`",
            FIX,
        ));
    };
    if *spec == "book" {
        return Ok(fa_journal::RetentionScope::Book);
    }
    if let Some(class_name) = spec.strip_prefix("class:") {
        let class = fa_model::EntryClass::from_name(class_name).ok_or_else(|| {
            let names: Vec<&str> = fa_model::EntryClass::ALL
                .iter()
                .map(|(_, n, _)| *n)
                .collect();
            named("entry class", class_name, &names)
        })?;
        return Ok(fa_journal::RetentionScope::EntryClass(class));
    }
    if let Some(kind_name) = spec.strip_prefix("kind:") {
        if let Ok(tag) = kind_name.parse::<u8>()
            && ev_policy.kind_by_tag(tag).is_some()
        {
            return Ok(fa_journal::RetentionScope::DocumentKind(tag));
        }
        let kind = ev_policy
            .kinds
            .iter()
            .find(|k| k.name == kind_name)
            .ok_or_else(|| {
                let names: Vec<&str> = ev_policy.kinds.iter().map(|k| k.name.as_str()).collect();
                named("document kind", kind_name, &names)
            })?;
        return Ok(fa_journal::RetentionScope::DocumentKind(kind.tag));
    }
    if let Some(subj_text) = spec.strip_prefix("subject:") {
        let vid = parse_subject_vid(subj_text, "--scope subject")?;
        return Ok(fa_journal::RetentionScope::Subjects(vec![vid]));
    }
    Err(usage(
        format!(
            "unknown retention `--scope {spec}`; expected `book`, `class:<EntryClass>`, `kind:<DocumentKind>`, or `subject:<vid|oid>`"
        ),
        FIX,
    ))
}

fn retention_scope_parts(
    scope: &fa_journal::RetentionScope,
    ev_policy: &EvidencePolicy,
) -> (String, Vec<Json>) {
    match scope {
        fa_journal::RetentionScope::Book => ("book".into(), Vec::new()),
        fa_journal::RetentionScope::EntryClass(class) => (
            format!("class:{}", class.name().unwrap_or("unknown")),
            Vec::new(),
        ),
        fa_journal::RetentionScope::DocumentKind(tag) => {
            let name = ev_policy
                .kind_by_tag(*tag)
                .map_or_else(|| tag.to_string(), |k| k.name.clone());
            (format!("kind:{name}"), Vec::new())
        }
        fa_journal::RetentionScope::Subjects(subjects) => (
            format!("subjects:{}", subjects.len()),
            subjects
                .iter()
                .map(|v| s(format!("{:032x}", v.0)))
                .collect(),
        ),
    }
}

pub(crate) fn retention_policy_row_json(
    active: &fa_journal::ActiveRetentionPolicy,
    ev_policy: &EvidencePolicy,
) -> Json {
    let (scope_label, subjects_json) = retention_scope_parts(&active.policy.scope, ev_policy);
    let (floor_kind, floor_value) = match active.policy.floor {
        fa_journal::RetentionFloor::Days(days) => ("days", Json::Int(i128::from(days))),
        fa_journal::RetentionFloor::Commits(commits) => ("commits", Json::Int(i128::from(commits))),
    };
    let effective_to = if active.policy.effective_to == fa_journal::policy::OPEN_END {
        Json::Null
    } else {
        s(active.policy.effective_to.render())
    };
    obj(vec![
        ("policy_oid", s(hex(&active.policy_oid.0))),
        (
            "control_entry",
            s(format!("{:032x}", active.control_entry.0)),
        ),
        ("activated_at", Json::Int(i128::from(active.activated_at.0))),
        ("authority", s(hex(&active.policy.authority.0))),
        ("scope", s(&scope_label)),
        ("subjects", Json::Arr(subjects_json)),
        ("floor_kind", s(floor_kind)),
        ("floor_value", floor_value),
        ("effective_from", s(active.policy.effective_from.render())),
        ("effective_to", effective_to),
    ])
}

fn retention_doc(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let ev_policy = policy()?;
    match args.positional.get(2).map(String::as_str) {
        Some("activate") => {
            const FIX: &str = "fa document retention activate --authority <document_oid> --scope book|class:<Class>|kind:<Kind> (--floor-days <N> | --floor-commits <N>) --from YYYY-MM-DD [--to YYYY-MM-DD] [--key K] [--dry-run [--plan-out <file>]] | fa document retention activate --plan <file|-> --approval <vid> --approval <vid>";
            let who = ctx.principal(args);
            let capability = ctx.capability(args, &["rule_change"])?;
            let approval_flags = args.flag_all("--approval");
            let is_dry = args.switch("--dry-run") || args.flag("--plan-out").is_some();
            if is_dry && (args.flag("--plan").is_some() || !approval_flags.is_empty()) {
                return Err(usage(
                    "--dry-run / --plan-out prepares a retention activation plan and commits nothing",
                    "commit with `fa document retention activate --plan <file> --approval <vid> --approval <vid>`",
                ));
            }
            // Enforce capability admission (including rule_change, book_id, expiry, and revocation)
            // before reading any host plan file or observing storage, and plan/arg
            // parsing precedes committing an AccessEvent.
            let mut parsed_retention = None;
            let mut book = ctx.books.open_admitted(args, |book| {
                if !is_dry {
                    fa_policy::admit_direct_write(&capability)
                        .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))?;
                }
                fa_policy::admit_class(
                    &capability,
                    &fa_policy::Intent {
                        principal: who,
                        trunk: true,
                        op: fa_policy::Op::RuleChange,
                        book: book.context().book_id,
                        legs: &[],
                    },
                    fa_model::EntryClass::POLICY_CONTROL,
                )
                .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))?;
                book.admit_current(&capability)??;
                let (ret_policy, proposal) = if let Some(plan_path) = args.flag("--plan") {
                    let bytes = read_plan_bytes(
                        &ctx.files,
                        plan_path,
                        RETENTION_PLAN_DOMAIN,
                        "retention policy activation",
                    )?;
                    decode_retention_plan(&bytes)?
                } else {
                    let authority_text = args.require("--authority", "<authority_document_oid>")?;
                    let authority = Oid(hex32(authority_text, "--authority")?);
                    let scope = parse_retention_scope(args, &ev_policy)?;
                    let floor = match (args.flag("--floor-days"), args.flag("--floor-commits")) {
                        (Some(days), None) => {
                            let n = days.parse::<u32>().map_err(|_| {
                                usage(
                                    format!(
                                        "--floor-days `{days}` is not a positive 32-bit integer"
                                    ),
                                    FIX,
                                )
                            })?;
                            fa_journal::RetentionFloor::Days(n)
                        }
                        (None, Some(commits)) => {
                            let n = commits.parse::<u64>().map_err(|_| {
                                usage(
                                    format!(
                                        "--floor-commits `{commits}` is not a positive 64-bit integer"
                                    ),
                                    FIX,
                                )
                            })?;
                            fa_journal::RetentionFloor::Commits(n)
                        }
                        (Some(_), Some(_)) => {
                            return Err(usage(
                                "specify either `--floor-days <N>` or `--floor-commits <N>`, not both",
                                FIX,
                            ));
                        }
                        (None, None) => {
                            return Err(usage(
                                "`fa document retention activate` requires `--floor-days <N>` or `--floor-commits <N>`",
                                FIX,
                            ));
                        }
                    };
                    let from_text = args
                        .flag("--from")
                        .or_else(|| args.flag("--effective"))
                        .ok_or_else(|| {
                            usage(
                                "`fa document retention activate` requires `--from YYYY-MM-DD`",
                                FIX,
                            )
                        })?;
                    let effective_from = DateDay::parse(from_text).map_err(|e| {
                        usage(format!("--from `{from_text}`: {e:?}"), "--from YYYY-MM-DD")
                    })?;
                    let effective_to = match args.flag("--to") {
                        Some(to_text) => DateDay::parse(to_text).map_err(|e| {
                            usage(format!("--to `{to_text}`: {e:?}"), "--to YYYY-MM-DD")
                        })?,
                        None => fa_journal::policy::OPEN_END,
                    };
                    let mut ret_policy = fa_journal::RetentionPolicy::new(
                        book.context().book_id,
                        scope,
                        floor,
                        authority,
                        effective_from,
                    );
                    ret_policy.effective_to = effective_to;
                    if let Err(why) = ret_policy.validate() {
                        return Err(usage(format!("retention policy is invalid: {why}"), FIX));
                    }
                    let policy_oid = ret_policy
                        .policy_oid()
                        .map_err(|e| Fail::Internal(format!("retention policy oid: {e}")))?;
                    let key = args
                        .flag("--key")
                        .map(|k| k.as_bytes().to_vec())
                        .unwrap_or_else(|| {
                            let oid_hex = hex(&policy_oid.0);
                            format!("retention:activate:{}", &oid_hex[..32]).into_bytes()
                        });
                    let description = args.flag("--description").unwrap_or("");
                    let proposal =
                        book.prepare_retention_activation(who, &ret_policy, &key, description)?;
                    (ret_policy, proposal)
                };
                parsed_retention = Some((ret_policy, proposal));
                Ok(())
            })?;
            let (ret_policy, proposal) = parsed_retention.ok_or_else(|| {
                Fail::Internal("retention activation plan missing after admission".into())
            })?;

            let policy_oid = ret_policy
                .policy_oid()
                .map_err(|e| Fail::Internal(format!("retention policy oid: {e}")))?;
            let digest = proposal
                .proposal_digest()
                .map_err(|e| Fail::Internal(format!("retention proposal digest: {e}")))?;

            if is_dry {
                let bytes = encode_retention_plan(&ret_policy, &proposal)?;
                let plan_out = args.flag("--plan-out");
                if let Some(path) = plan_out {
                    write_post_plan(&ctx.files, path, &bytes)?;
                }
                ctx.out.at_book(&book)?;
                let policy_hex = hex(&policy_oid.0);
                let digest_hex = hex(&digest);
                let (scope_label, _) = retention_scope_parts(&ret_policy.scope, &ev_policy);
                ctx.out.event(
                    "retention_policy_planned",
                    vec![
                        ("policy_oid", s(&policy_hex)),
                        ("proposal_digest", s(&digest_hex)),
                        ("scope", s(&scope_label)),
                        ("floor", s(ret_policy.floor.describe())),
                        ("effective_from", s(ret_policy.effective_from.render())),
                        ("bytes", s(hex(&bytes))),
                        ("plan", plan_out.map_or(Json::Null, s)),
                    ],
                    &format!(
                        "planned retention policy {policy_hex} ({scope_label}, floor {}); two Human approvers bind proposal {digest_hex}",
                        ret_policy.floor.describe()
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
                book.activate_retention_policy(fa_journal::RetentionActivationRequest {
                    policy: ret_policy.clone(),
                    proposal,
                    capability,
                    approvals,
                })??;
            ctx.out.at_book(&book)?;
            let policy_hex = hex(&activated.policy_oid.0);
            let entry_hex = format!("{:032x}", activated.control_entry.0);
            ctx.out.event(
                "retention_policy_activated",
                vec![
                    ("policy_oid", s(&policy_hex)),
                    ("control_entry", s(&entry_hex)),
                    (
                        "recorded_at",
                        Json::Int(i128::from(activated.recorded_at.0)),
                    ),
                    (
                        "security_policy_epoch",
                        Json::Int(i128::from(activated.security_policy_epoch)),
                    ),
                    ("already_recorded", Json::Bool(activated.already_recorded)),
                ],
                &format!(
                    "activated retention policy {policy_hex} (entry {entry_hex}, recorded at {})",
                    activated.recorded_at.0
                ),
            );
            Ok(())
        }
        Some("list") => {
            if args.positional.len() != 3 {
                return Err(usage(
                    "`fa document retention list` takes no positional arguments",
                    "fa document retention list --book <dir> --json",
                ));
            }
            let who = ctx.principal(args);
            let cap = ctx.capability(args, &["read"])?;
            let book = ctx
                .books
                .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
            let active = book.active_retention_policies(&cap)??;
            ctx.out.at_book(&book)?;
            let rows: Vec<Json> = active
                .iter()
                .map(|a| retention_policy_row_json(a, &ev_policy))
                .collect();
            let human = if active.is_empty() {
                "no active retention policies".to_string()
            } else {
                active
                    .iter()
                    .map(|a| {
                        let (scope_label, _) = retention_scope_parts(&a.policy.scope, &ev_policy);
                        format!(
                            "{}  entry {:032x}  {}  floor {}  from {}",
                            hex(&a.policy_oid.0),
                            a.control_entry.0,
                            scope_label,
                            a.policy.floor.describe(),
                            a.policy.effective_from.render(),
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            ctx.out.event(
                "retention_policies",
                vec![
                    ("count", Json::Int(rows.len() as i128)),
                    ("policies", Json::Arr(rows)),
                ],
                &human,
            );
            Ok(())
        }
        Some("cut") => {
            const FIX: &str = "fa document retention cut <subject_vid_or_oid> --seq <commit_seq> --day YYYY-MM-DD [--dry-run] --book <dir> --json";
            let subject_text = args
                .positional
                .get(3)
                .map(String::as_str)
                .or_else(|| args.flag("--subject"))
                .ok_or_else(|| {
                    usage(
                        "`fa document retention cut` needs a subject vid or document oid",
                        FIX,
                    )
                })?;
            let subject = parse_subject_vid(subject_text, "retention cut subject")?;
            let seq_text = args.require("--seq", "<commit_seq>")?;
            let cut_seq =
                CommitSeq(seq_text.parse::<u64>().map_err(|_| {
                    usage(format!("--seq `{seq_text}` is not a commit sequence"), FIX)
                })?);
            let day_text = args.require("--day", "YYYY-MM-DD")?;
            let cut_day = DateDay::parse(day_text)
                .map_err(|e| usage(format!("--day `{day_text}`: {e:?}"), "--day YYYY-MM-DD"))?;
            let capability = ctx.capability(args, &["erase"])?;
            let book = ctx.books.open_admitted(args, |book| {
                fa_policy::require(
                    &capability,
                    fa_policy::Op::Erase,
                    "evaluating a retention cut",
                )
                .and_then(|()| fa_policy::scope(&capability, book.context().book_id))
                .and_then(|()| {
                    fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None)
                })
                .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))?;
                book.admit_current(&capability)??;
                Ok(())
            })?;
            if args.switch("--dry-run") {
                book.evaluate_retention_cut(&capability, subject, cut_seq, cut_day)??;
            } else {
                book.retention_cut(&capability, subject, cut_seq, cut_day)??;
            }
            ctx.out.at_book(&book)?;
            let subj_hex = format!("{:032x}", subject.0);
            ctx.out.event(
                "retention_cut_evaluated",
                vec![
                    ("subject", s(&subj_hex)),
                    ("cut_seq", Json::Int(i128::from(cut_seq.0))),
                    ("cut_day", s(cut_day.render())),
                    ("admissible", Json::Bool(true)),
                ],
                &format!(
                    "subject {subj_hex} at seq {} / day {} clears active holds and retention floors",
                    cut_seq.0,
                    cut_day.render()
                ),
            );
            Ok(())
        }
        Some("cadence") => {
            const FIX: &str = "fa document retention cadence --cadence-commits <N> [--cadence-days <N>] --book <dir> --json";
            let commits_text = args.require("--cadence-commits", "<N>")?;
            let cadence_commits = commits_text.parse::<u64>().map_err(|_| {
                usage(
                    format!("--cadence-commits `{commits_text}` is not a positive 64-bit integer"),
                    FIX,
                )
            })?;
            let cadence_days = match args.flag("--cadence-days") {
                Some(days_text) => Some(days_text.parse::<u32>().map_err(|_| {
                    usage(
                        format!("--cadence-days `{days_text}` is not a positive 32-bit integer"),
                        FIX,
                    )
                })?),
                None => None,
            };
            let who = ctx.principal(args);
            let cap = ctx.capability(args, &["read"])?;
            let book = ctx
                .books
                .open_admitted(args, |book| crate::rea::admit_read(book, who, &cap))?;
            let active = book.check_checkpoint_cadence(&cap, cadence_commits, cadence_days)??;
            ctx.out.at_book(&book)?;
            ctx.out.event(
                "retention_cadence_checked",
                vec![
                    ("cadence_commits", Json::Int(i128::from(cadence_commits))),
                    (
                        "cadence_days",
                        cadence_days.map_or(Json::Null, |d| Json::Int(i128::from(d))),
                    ),
                    ("policies_checked", Json::Int(active.len() as i128)),
                ],
                &format!(
                    "checkpoint cadence ({cadence_commits} commits{}) satisfies all {} active retention floor(s)",
                    cadence_days.map_or_else(String::new, |d| format!(", {d} days")),
                    active.len()
                ),
            );
            Ok(())
        }
        other => Err(usage(
            format!(
                "`fa document retention` needs `activate`, `list`, `cut`, or `cadence`{}",
                other.map_or_else(String::new, |o| format!(" (got `{o}`)"))
            ),
            "fa document retention activate|list|cut|cadence ...",
        )),
    }
}
