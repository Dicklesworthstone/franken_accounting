//! Export existing Notary formats for the independent `fa-verify` executable.

mod scenario_package;

use std::io::Write;

use fa::{Book, ProofKind, ProofRequest};
use fa_model::{Oid, account_vid};
use fa_policy::{Capability, Op};
use fa_time::DateDay;
use fgdb_types::VId;

use crate::args::Args;
use crate::cli::{Ctx, Fail, Files, Out, hex, shell_word, usage};
use crate::json::{Json, obj, s};

const EXAMPLE: &str = "fa proof signed-checkpoint|checkpoint|state|inclusion|consistency|suffix|prefix|access-log|balance|evidence-disclosure --state <oid|latest> [--out <new-file>] --json";

const SUFFIX_EXAMPLE: &str = "fa proof suffix --state <retained-state-oid> [--next-state <oid|latest>] [--out <new-directory>] --json";
const ACCESS_PACKAGE_EXAMPLE: &str = "fa proof access-log --certificate C:<retained-access-log-digest> [--state <oid|latest>] [--out <new-file>] --json";

pub(crate) fn fixed_hex<const N: usize>(text: &str, what: &str) -> Result<[u8; N], Fail> {
    if text.len() != N * 2 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(usage(
            format!("{what} requires exactly {} hexadecimal digits", N * 2),
            EXAMPLE,
        ));
    }
    let mut result = [0; N];
    for (byte, pair) in result.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        let pair = std::str::from_utf8(pair)
            .map_err(|_| usage(format!("invalid {what} hexadecimal input"), EXAMPLE))?;
        *byte = u8::from_str_radix(pair, 16)
            .map_err(|_| usage(format!("invalid {what} hexadecimal input"), EXAMPLE))?;
    }
    Ok(result)
}

fn required<'a>(args: &'a Args, flag: &str) -> Result<&'a str, Fail> {
    args.flag(flag)
        .filter(|text| !text.trim().is_empty())
        .ok_or_else(|| {
            usage(
                format!("proof {} requires {flag}", args.positional[1]),
                EXAMPLE,
            )
        })
}

pub(crate) fn proof_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage("proof needs exactly one proof kind", EXAMPLE));
    }
    let kind = args.positional[1].as_str();
    for flag in [
        "--state",
        "--next-state",
        "--entry",
        "--account",
        "--unit",
        "--as-of",
        "--out",
        "--document",
        "--role",
        "--certificate",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(format!("proof takes only one {flag}"), EXAMPLE));
        }
    }
    if args
        .switches
        .iter()
        .filter(|flag| *flag == "--with-record")
        .count()
        > 1
    {
        return Err(usage("proof takes --with-record only once", EXAMPLE));
    }
    let applicable: &[&str] = match kind {
        "signed-checkpoint" | "checkpoint" | "state" | "prefix" => &[],
        "access-log" => &["--certificate"],
        "inclusion" => &["--entry"],
        "consistency" | "suffix" => &["--next-state"],
        "balance" => &["--account", "--unit", "--as-of"],
        "evidence-disclosure" => &["--entry", "--document", "--role", "--chunk"],
        _ => return Err(usage(format!("unknown proof kind {kind}"), EXAMPLE)),
    };
    for flag in [
        "--next-state",
        "--entry",
        "--account",
        "--unit",
        "--as-of",
        "--document",
        "--role",
        "--chunk",
        "--certificate",
    ] {
        if args.flag(flag).is_some() && !applicable.contains(&flag) {
            return Err(usage(
                format!("{flag} does not apply to proof {kind}"),
                EXAMPLE,
            ));
        }
    }
    if args.switch("--with-record") && !matches!(kind, "inclusion" | "prefix") {
        return Err(usage(
            "--with-record applies only to inclusion or prefix proofs",
            "fa proof prefix --with-record --out <new-file> --json",
        ));
    }
    let access_certificate = args
        .flag("--certificate")
        .map(|value| {
            let digest = value.strip_prefix("C:").ok_or_else(|| {
                usage(
                    "--certificate names a retained access-log certificate",
                    ACCESS_PACKAGE_EXAMPLE,
                )
            })?;
            fixed_hex::<32>(digest, "--certificate C:<digest>")
        })
        .transpose()?;
    let state = match args.flag("--state") {
        None | Some("latest") => None,
        Some(text) => Some(Oid(fixed_hex(text, "--state")?)),
    };
    let entry = if matches!(kind, "inclusion" | "evidence-disclosure") {
        let text = required(args, "--entry")?;
        let bytes = fixed_hex::<16>(text.strip_prefix("E:").unwrap_or(text), "--entry")?;
        Some(VId(u128::from_be_bytes(bytes)))
    } else {
        None
    };
    let next_state = match kind {
        "consistency" => Some(Oid(fixed_hex(
            required(args, "--next-state")?,
            "--next-state",
        )?)),
        "suffix" => match args.flag("--next-state") {
            None | Some("latest") => None,
            Some(text) => Some(Oid(fixed_hex(text, "--next-state")?)),
        },
        _ => None,
    };
    // A suffix extends the state the recipient retained: no default.
    let retained = match (kind, state) {
        ("suffix", None) => {
            return Err(usage(
                "proof suffix extends a retained state: --state names that state's 64-hex oid",
                SUFFIX_EXAMPLE,
            ));
        }
        ("suffix", Some(state)) => Some(fa::SuffixRequest { state, next_state }),
        _ => None,
    };
    let account = if kind == "balance" {
        Some(required(args, "--account")?)
    } else {
        None
    };
    let unit = if kind == "balance" {
        Some(required(args, "--unit")?)
    } else {
        None
    };
    let cutoff = args
        .flag("--as-of")
        .map(|text| {
            DateDay::parse(text).map_err(|e| {
                usage(
                    format!("--as-of: {e}"),
                    "pass an inclusive civil date YYYY-MM-DD",
                )
            })
        })
        .transpose()?;
    let output = args.flag("--out");
    if output.is_some_and(|path| path.is_empty() || path == "-") {
        return Err(usage(
            "--out names a new binary file; - is not an output file",
            "omit --out to receive the complete proof as inline hex",
        ));
    }
    // A bound MCP host reuses its launch capability. Only the ordinary
    // embedded-owner route supplies these implied read/production operations.
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "produce"])?;
    for op in [Op::Read, Op::Produce] {
        fa_policy::require(&capability, op, "exporting accounting proofs")
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_read(&capability, principal, book.context().book_id)
            .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        Ok(())
    })?;
    if kind == "evidence-disclosure" {
        let entry_vid = entry.ok_or_else(|| usage("--entry is required", EXAMPLE))?;
        let document = Oid(fixed_hex(required(args, "--document")?, "--document")?);
        let policy = fa_registry::evidence_policy::EvidencePolicy::embedded()
            .map_err(|e| Fail::Internal(format!("evidence policy: {e}")))?;
        let role_spec = args.flag("--role").unwrap_or("Source");
        let role_row = policy
            .role_by_name(role_spec)
            .or_else(|| {
                role_spec
                    .parse::<u8>()
                    .ok()
                    .and_then(|t| policy.role_by_tag(t))
            })
            .ok_or_else(|| usage(format!("unknown evidence role {role_spec}"), EXAMPLE))?;
        let chunk_args = args.flag_all("--chunk");
        let requested_chunks: Vec<u64> = if chunk_args.is_empty() {
            vec![0]
        } else {
            chunk_args
                .iter()
                .map(|c| {
                    c.parse::<u64>().map_err(|_| {
                        usage(
                            format!("--chunk {c} must be a non-negative integer"),
                            EXAMPLE,
                        )
                    })
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        let Some((stored_entry, _)) = book.read_entry(&capability, entry_vid)?? else {
            return Err(usage(
                format!("entry {:032x} is not in this book", entry_vid.0),
                EXAMPLE,
            ));
        };
        let artifact = book.export_evidence_disclosure(
            &capability,
            fa::EvidenceDisclosureRequest {
                state,
                entry: entry_vid,
                expected_entry_digest: stored_entry.entry_digest,
                document,
                role: role_row.tag,
            },
            &requested_chunks,
        )??;
        let max_inline = crate::verbs::registry()
            .map_err(|e| Fail::Internal(e.into()))?
            .daemon
            .max_frame_bytes
            .saturating_sub(32 * 1024)
            / 2;
        if output.is_none()
            && artifact.inclusion.bytes.len() + artifact.disclosure.bytes.len() > max_inline
        {
            return Err(fa_journal::Refusal::new(
                fa::proof::code::PROOF_EXPORT_LIMIT,
                fa_journal::exit::USAGE,
                "the evidence disclosure is too large for the inline JSON transport",
                "plan §13.1–§13.3 (complete proofs are never truncated)",
                "the owner can export a binary --out file; a bound MCP caller must request a smaller chunk subset",
            )
            .into());
        }
        if let Some(path) = output {
            write_new(
                &ctx.files.resolve(path),
                path,
                &artifact.disclosure.bytes,
                "evidence disclosure",
                "--out",
            )?;
        }
        let cp = &artifact.inclusion.checkpoint;
        let public_key = hex(&book.checkpoint_public_key());
        ctx.out.at_book(&book)?;
        ctx.out.known_at(cp.state.through_seq);
        let (access_str, contract_val) = match artifact.disclosure.access {
            fa::DisclosureAccess::Full => ("full", Json::Null),
            fa::DisclosureAccess::Redacted { contract } => {
                ("redacted", Json::Int(i128::from(contract)))
            }
        };
        let disclosure_hex = output.is_none().then(|| hex(&artifact.disclosure.bytes));
        let human = format!(
            "Exported journal-authenticated evidence disclosure for entry {:032x} citing document {} (role {}, access {access_str}, {} chunk(s)) from checkpoint {} through sequence {}.",
            entry_vid.0,
            hex(&artifact.citation.document_oid.0),
            role_row.name,
            artifact.disclosure.requested_chunks.len(),
            hex(&cp.oid.0),
            cp.state.through_seq.0,
        );
        ctx.out.event(
            "evidence_disclosure_exported",
            vec![
                ("entry", s(format!("{:032x}", entry_vid.0))),
                ("entry_digest", s(hex(&artifact.entry_digest))),
                ("document_oid", s(hex(&artifact.citation.document_oid.0))),
                ("doc_commit", s(hex(&artifact.citation.doc_commit))),
                ("role", s(&role_row.name)),
                ("state_oid", s(hex(&cp.oid.0))),
                ("through_seq", Json::Int(i128::from(cp.state.through_seq.0))),
                (
                    "requested_chunks",
                    Json::Arr(
                        artifact
                            .disclosure
                            .requested_chunks
                            .iter()
                            .map(|c| Json::Int(i128::from(*c)))
                            .collect(),
                    ),
                ),
                ("access", s(access_str)),
                ("contract", contract_val),
                ("inclusion_bytes", s(hex(&artifact.inclusion.bytes))),
                (
                    "disclosure_bytes",
                    disclosure_hex.as_ref().map_or(Json::Null, s),
                ),
                ("file", output.map_or(Json::Null, s)),
                ("checkpoint_public_key", s(&public_key)),
            ],
            &human,
        );
        return Ok(());
    }
    if let Some(request) = retained {
        return export_suffix(
            &mut ctx.out,
            &ctx.files,
            &book,
            principal,
            &capability,
            request,
            output,
        );
    }
    let proof_kind = match kind {
        "state" => ProofKind::State,
        "checkpoint" => ProofKind::Checkpoint,
        "signed-checkpoint" => ProofKind::SignedCheckpoint,
        "prefix" if args.switch("--with-record") => ProofKind::PrefixWithRecords,
        "prefix" => ProofKind::Prefix,
        "access-log" => ProofKind::AccessLog,
        "inclusion" => ProofKind::Inclusion {
            entry: entry.ok_or_else(|| usage("--entry is required", EXAMPLE))?,
            with_record: args.switch("--with-record"),
        },
        "consistency" => ProofKind::Consistency {
            next_state: next_state.ok_or_else(|| usage("--next-state is required", EXAMPLE))?,
        },
        "balance" => {
            let code = account.ok_or_else(|| usage("--account is required", EXAMPLE))?;
            let unit_code = unit.ok_or_else(|| usage("--unit is required", EXAMPLE))?;
            let unit = resolve_proof_unit(
                &mut book,
                &capability,
                state,
                code,
                unit_code,
                cutoff,
                |versions| {
                    let mut rest = String::new();
                    for flag in ["--as-of", "--state"] {
                        if let Some(value) = args.flag(flag) {
                            rest.push_str(&format!(" {flag} {}", shell_word(value)));
                        }
                    }
                    let proofs: Vec<String> = versions
                        .iter()
                        .map(|version| {
                            format!(
                                "`fa proof balance --account {} --unit {version}{rest}`",
                                shell_word(code)
                            )
                        })
                        .collect();
                    format!("one proof for each version: {}", proofs.join(", then "))
                },
            )?;
            ProofKind::Balance {
                account: account_vid(book.context().book_id, code),
                unit,
                effective_through: cutoff,
            }
        }
        _ => return Err(usage("unknown proof kind", EXAMPLE)),
    };
    let mut artifact = book.export_proof(
        principal,
        &capability,
        ProofRequest {
            state,
            kind: proof_kind,
        },
    )??;
    if let Some(digest) = access_certificate {
        let retained = book.read_report_artifact(principal, &capability, &digest)??;
        let certificate = retained.canonical_bytes()?;
        let report = fa::AccessLogCertificate::decode(&certificate)?.report()?;
        let state = &artifact.checkpoint.state;
        if report.book_id != state.book_id
            || state.branch_id != fa_model::Id128::TRUNK
            || report.known_at > state.through_seq
            || state
                .access_after
                .is_none_or(|after| report.request.since < after)
        {
            return Err(fa_journal::Refusal::new(
                fa::certificate::code::CERTIFICATE_INVALID,
                fa_journal::exit::VERIFICATION,
                "the signed checkpoint does not cover this retained access-log certificate",
                "plan §9.7 / §13.3 (signed access coverage and exact recorded interval)",
                "select a same-book trunk checkpoint that covers the full interval after access coverage begins",
            ).into());
        }
        artifact.bytes = package_access_log(&artifact.bytes, &certificate)?;
    }
    // Hex doubles wire size. Keep room for the JSON response envelope and
    // checkpoint metadata; file exports retain the full 64 MiB binary limit.
    let max_inline = crate::verbs::registry()
        .map_err(|e| Fail::Internal(e.into()))?
        .daemon
        .max_frame_bytes
        .saturating_sub(32 * 1024)
        / 2;
    if output.is_none() && artifact.bytes.len() > max_inline {
        return Err(fa_journal::Refusal::new(
            fa::proof::code::PROOF_EXPORT_LIMIT,
            fa_journal::exit::USAGE,
            "the proof is too large for the inline JSON transport",
            "plan §13.1–§13.3 (complete proofs are never truncated)",
            "the owner can export a binary --out file; a bound MCP caller must select an earlier checkpoint or an inclusion proof",
        ).into());
    }
    if let Some(path) = output {
        write_new(
            &ctx.files.resolve(path),
            path,
            &artifact.bytes,
            "proof",
            "--out",
        )?;
    }
    let state = &artifact.checkpoint;
    let checkpoint = fa::proof::checkpoint_bytes(state)?;
    let next_bytes = artifact
        .next_checkpoint
        .as_ref()
        .map(fa::proof::checkpoint_bytes)
        .transpose()?;
    let claim = match proof_kind {
        ProofKind::State => obj(vec![
            (
                "evidence_after_seq",
                state
                    .state
                    .evidence_after
                    .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
            ),
            (
                "access_after_seq",
                state
                    .state
                    .access_after
                    .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
            ),
        ]),
        ProofKind::Inclusion { entry, with_record } => obj(vec![
            ("entry", s(format!("{:032x}", entry.0))),
            ("with_record", Json::Bool(with_record)),
        ]),
        ProofKind::PrefixWithRecords => obj(vec![
            ("with_record", Json::Bool(true)),
            ("payload_coverage", s("all_checkpoint_entries")),
        ]),
        ProofKind::AccessLog => obj(vec![
            ("with_record", Json::Bool(true)),
            ("payload_coverage", s("all_checkpoint_records")),
            ("signature_scope", s("checkpoint")),
            ("meaning", s("recorded_pre_disclosure_attempts")),
            (
                "access_after_seq",
                state
                    .state
                    .access_after
                    .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
            ),
        ]),
        ProofKind::Balance {
            account,
            unit,
            effective_through,
        } => obj(vec![
            ("account", s(format!("{:032x}", account.0))),
            ("unit", Json::Int(i128::from(unit.0))),
            (
                "effective_through",
                effective_through.map_or(Json::Null, |day| s(day.to_string())),
            ),
        ]),
        _ => obj(vec![]),
    };
    ctx.out.at_book(&book)?;
    ctx.out.known_at(state.state.through_seq);
    if let Some(day) = cutoff {
        ctx.out.effective(format!("as-of:{day}"));
    }
    let encoded = output.is_none().then(|| hex(&artifact.bytes));
    let public_key = hex(&book.checkpoint_public_key());
    let signed = matches!(
        proof_kind,
        ProofKind::SignedCheckpoint | ProofKind::AccessLog
    );
    let trust_note = if proof_kind == ProofKind::AccessLog {
        "The file contains the canonical state, its signed checkpoint and every checkpoint payload. Verify your independently selected source and interval with `fa-verify access-log <proof-file> --book <expected-book-id> --branch <expected-branch-id> --key <trusted-key> --after-seq <exclusive-start> --through-seq <inclusive-end> [--reader <principal-vid>] [--expect-checkpoint <retained-checkpoint-oid>]`. The result proves recorded access attempts; successful delivery is not established.".to_string()
    } else if proof_kind == ProofKind::State {
        format!(
            "Authenticate this full state's oid against its signed checkpoint. Export signed-checkpoint and prefix --with-record using the same --state {}. A raw 80-byte checkpoint does not bind the evidence or access coverage boundaries. Verify an independently selected access-log interval with `fa-verify access-log <prefix-file> --state <state-file> --checkpoint <signed-checkpoint-file> --key {public_key} --after-seq <exclusive-start> --through-seq <inclusive-end> [--reader <principal-vid>]`.",
            hex(&state.oid.0),
        )
    } else if signed {
        format!(
            "This is the signed TransparencyCheckpoint; check it with `fa-verify checkpoint <file> --key {public_key}`, and judge proofs against it with `--checkpoint <file> --key {public_key}`."
        )
    } else {
        format!(
            "Judge it against the state's signed checkpoint (`fa proof signed-checkpoint`) with `--key {public_key}`, or against the raw statement with `--unsigned-checkpoint` once you trust that statement independently."
        )
    };
    let mut human = format!(
        "Exported {} (scope: {}) from checkpoint {} through sequence {}: {} bytes{}.\n{trust_note}{}",
        proof_kind.name(),
        proof_kind.scope(),
        hex(&state.oid.0),
        state.state.through_seq.0,
        artifact.bytes.len(),
        output.map_or_else(String::new, |path| format!(" in {path}")),
        encoded
            .as_ref()
            .map_or_else(String::new, |bytes| format!("\nProof bytes (hex): {bytes}")),
    );
    if access_certificate.is_some() {
        human.push_str("\nThe file includes the retained access-log certificate. Pass its independently retained digest with `fa-verify access-log --expect-certificate <64-hex>`.");
    }
    if proof_kind == ProofKind::PrefixWithRecords {
        human.push_str("\nIncludes EVERY checkpoint entry payload, not an account-filtered extract. No posted-balance or migration-visibility claim is made.");
    }
    ctx.out.event(
        "proof_exported",
        vec![
            ("kind", s(proof_kind.name())),
            ("scope", s(proof_kind.scope())),
            ("state_oid", s(hex(&state.oid.0))),
            ("recorded_at", Json::Int(i128::from(state.recorded_at.0))),
            (
                "through_seq",
                Json::Int(i128::from(state.state.through_seq.0)),
            ),
            ("leaf_count", Json::Int(i128::from(state.state.leaf_count))),
            ("root", s(hex(&state.state.root))),
            ("checkpoint_bytes", s(hex(&checkpoint))),
            (
                "next_state_oid",
                artifact
                    .next_checkpoint
                    .as_ref()
                    .map_or(Json::Null, |next| s(hex(&next.oid.0))),
            ),
            (
                "next_checkpoint_bytes",
                next_bytes
                    .as_ref()
                    .map_or(Json::Null, |bytes| s(hex(bytes))),
            ),
            ("signatures", s(if signed { "ed25519" } else { "unsigned" })),
            (
                "trust",
                s(if proof_kind == ProofKind::AccessLog {
                    "recipient_book_branch_and_checkpoint_key"
                } else if signed {
                    "checkpoint_public_key"
                } else if proof_kind == ProofKind::State {
                    "signed_state_oid_required"
                } else {
                    "external_checkpoint_required"
                }),
            ),
            ("checkpoint_public_key", s(&public_key)),
            ("claim", claim),
            ("byte_len", Json::Int(artifact.bytes.len() as i128)),
            ("bytes", encoded.as_ref().map_or(Json::Null, s)),
            ("file", output.map_or(Json::Null, s)),
        ],
        &human,
    );
    Ok(())
}

fn package_access_log(proof: &[u8], certificate: &[u8]) -> Result<Vec<u8>, Fail> {
    // This producer format is decoded independently by fa-verify.
    const FORMAT: &[u8] = b"fa:access-log-package:v1";
    let size = 12 + FORMAT.len() + proof.len() + certificate.len();
    if size > fa::proof::MAX_PROOF_BYTES {
        return Err(fa_journal::Refusal::new(
            fa::proof::code::PROOF_EXPORT_LIMIT,
            fa_journal::exit::USAGE,
            "the proof and retained certificate exceed the 64 MiB package limit",
            "plan §13.3 (bounded portable evidence)",
            "export the access-log proof and certificate separately",
        )
        .into());
    }
    let mut writer = fa_model::Writer::with_capacity(size);
    writer.bytes(FORMAT).bytes(proof).bytes(certificate);
    writer
        .finish()
        .map_err(|error| Fail::Internal(format!("access-log package encoding: {error}")))
}

/// `fa proof suffix` (plan §13.2): the complete record-bearing suffix from
/// the recorded state a recipient retained to a later one. The output is the
/// consistency proof and one record-bearing inclusion proof per appended
/// leaf, controls and evidence records included, in the existing formats
/// `fa-verify consistency` and `fa-verify inclusion` check against the two
/// signed checkpoints. With `--out`, a new directory holds `consistency.bin`
/// and one `record-<leaf>.bin` per leaf, zero-padded so that name order is
/// leaf order; otherwise everything is inline hex.
fn export_suffix(
    out: &mut Out,
    files: &Files,
    book: &Book,
    principal: VId,
    capability: &fa_policy::Capability,
    request: fa::SuffixRequest,
    output: Option<&str>,
) -> Result<(), Fail> {
    let artifact = book.export_suffix(principal, capability, request)??;
    let from = artifact.checkpoint.state.leaf_count;
    let to = artifact.next_checkpoint.state.leaf_count;
    let byte_len = artifact
        .records
        .iter()
        .map(Vec::len)
        .fold(artifact.consistency.len(), usize::saturating_add);
    let max_inline = crate::verbs::registry()
        .map_err(|e| Fail::Internal(e.into()))?
        .daemon
        .max_frame_bytes
        .saturating_sub(32 * 1024)
        / 2;
    if output.is_none() && byte_len > max_inline {
        return Err(fa_journal::Refusal::new(
            fa::proof::code::PROOF_EXPORT_LIMIT,
            fa_journal::exit::USAGE,
            "the suffix is too large for the inline JSON transport",
            "plan §13.1–§13.3 (complete proofs are never truncated)",
            "the owner can export a new --out directory; a bound MCP caller must select a nearer --next-state",
        )
        .into());
    }
    let mut written = Vec::new();
    if let Some(path) = output {
        std::fs::create_dir(files.resolve(path)).map_err(|e| {
            usage(
                format!("cannot create the suffix directory {path}: {e}"),
                "choose a new --out directory; an existing path is never reused",
            )
        })?;
        let consistency = format!("{path}/consistency.bin");
        write_new(
            &files.resolve(&consistency),
            &consistency,
            &artifact.consistency,
            "consistency proof",
            "--out",
        )?;
        written.push(consistency);
        for (leaf, record) in (from..).zip(&artifact.records) {
            let file = format!("{path}/record-{leaf:06}.bin");
            write_new(
                &files.resolve(&file),
                &file,
                record,
                "suffix record",
                "--out",
            )?;
            written.push(file);
        }
    }
    let public_key = hex(&book.checkpoint_public_key());
    let old = &artifact.checkpoint;
    let next = &artifact.next_checkpoint;
    let verify = match output {
        Some(path) => format!(
            "fa-verify consistency --proof {} --checkpoint <retained signed checkpoint of {}> --next-checkpoint <signed checkpoint of {}> --key {public_key} --json, then fa-verify inclusion --proof <each record file, in name order> --checkpoint <signed checkpoint of {}> --key {public_key} --json; leaves {from}..{to}",
            crate::cli::quoted_argument(&format!("{path}/consistency.bin")),
            hex(&old.oid.0),
            hex(&next.oid.0),
            hex(&next.oid.0),
        ),
        None => format!(
            "write consistency and each record to files, then fa-verify consistency --proof <file> --checkpoint <retained signed checkpoint of {}> --next-checkpoint <signed checkpoint of {}> --key {public_key} --json and fa-verify inclusion --proof <record file> --checkpoint <signed checkpoint of {}> --key {public_key} --json for leaves {from}..{to}",
            hex(&old.oid.0),
            hex(&next.oid.0),
            hex(&next.oid.0),
        ),
    };
    out.at_book(book)?;
    out.known_at(next.state.through_seq);
    let inline = output.is_none();
    let human = format!(
        "Exported the complete suffix from checkpoint {} (leaf {from}) to {} (leaf {to}, through sequence {}): a consistency proof and {} record(s), {byte_len} bytes{}. Every appended record is disclosed, controls and evidence records included.",
        hex(&old.oid.0),
        hex(&next.oid.0),
        next.state.through_seq.0,
        artifact.records.len(),
        output.map_or_else(String::new, |path| format!(" in {path}")),
    );
    out.event(
        "proof_suffix_exported",
        vec![
            ("state_oid", s(hex(&old.oid.0))),
            ("next_state_oid", s(hex(&next.oid.0))),
            ("from_leaf", Json::Int(i128::from(from))),
            ("to_leaf", Json::Int(i128::from(to))),
            (
                "through_seq",
                Json::Int(i128::from(next.state.through_seq.0)),
            ),
            (
                "checkpoint_bytes",
                s(hex(&fa::proof::checkpoint_bytes(old)?)),
            ),
            (
                "next_checkpoint_bytes",
                s(hex(&fa::proof::checkpoint_bytes(next)?)),
            ),
            ("checkpoint_public_key", s(&public_key)),
            ("record_count", Json::Int(artifact.records.len() as i128)),
            ("byte_len", Json::Int(byte_len as i128)),
            (
                "consistency",
                if inline {
                    s(hex(&artifact.consistency))
                } else {
                    Json::Null
                },
            ),
            (
                "records",
                if inline {
                    Json::Arr(artifact.records.iter().map(|r| s(hex(r))).collect())
                } else {
                    Json::Null
                },
            ),
            ("directory", output.map_or(Json::Null, s)),
            (
                "files",
                if inline {
                    Json::Null
                } else {
                    Json::Arr(written.iter().map(|f| s(f.as_str())).collect())
                },
            ),
            ("verify", s(verify)),
        ],
        &human,
    );
    Ok(())
}

/// Write `bytes` to a new private file (`0600`); an existing path is never
/// overwritten.
pub(crate) fn write_new(
    target: &std::path::Path,
    path: &str,
    bytes: &[u8],
    what: &str,
    flag: &str,
) -> Result<(), Fail> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(target).map_err(|e| {
        Fail::Io(format!("cannot create {what} file {path}: {e}; choose a new {flag} path; an existing file is never overwritten"))
    })?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|e| {
        Fail::Io(format!("could not finish {what} file {path}: {e}; preserve the partial file and retry with a new path"))
    })
}

const BUNDLE_EXAMPLE: &str = "fa bundle produce [--certificate <C:oid|file|->] [--expect '<request JSON>'] [--state <oid|latest>] [--account <code> --from YYYY-MM-DD --to YYYY-MM-DD | --entry <vid>...] [--balance <code>:<UNIT>[:YYYY-MM-DD]]... [--inline-documents] [--with-closures] [--with-connector-proofs] [--with-signer-proofs] [--out <new.fab> --receipt-out <new-file>] --json";

/// A bundle's scope arguments, checked before the book is opened: `--state`
/// (a recorded state's 64-hex oid, or `latest`), and one scope, `--account`
/// with `--from`/`--to`, `--entry`..., or neither (the complete prefix).
/// Shared by `fa bundle produce` and `fa produce --bundle`.
pub(crate) struct BundleScopeArgs<'a> {
    pub(crate) state: Option<Oid>,
    account: Option<(&'a str, i32, i32)>,
    entries: Vec<VId>,
}

pub(crate) fn bundle_scope_args<'a>(
    args: &'a Args,
    example: &str,
) -> Result<BundleScopeArgs<'a>, Fail> {
    for flag in ["--state", "--account", "--from", "--to"] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(format!("bundle takes only one {flag}"), example));
        }
    }
    let state = match args.flag("--state") {
        None | Some("latest") => None,
        Some(text) => Some(Oid(fixed_hex(text, "--state")?)),
    };
    let entries = args.flag_all("--entry");
    let account = args.flag("--account");
    let interval = (args.flag("--from"), args.flag("--to"));
    if account.is_some() && !entries.is_empty() {
        return Err(usage(
            "a bundle has one scope: --account with --from/--to, or --entry, or neither (the complete prefix)",
            example,
        ));
    }
    if account.is_none() && (interval.0.is_some() || interval.1.is_some()) {
        return Err(usage("--from and --to bound an --account scope", example));
    }
    let day = |flag: &str, text: Option<&str>| -> Result<i32, Fail> {
        let text = text.ok_or_else(|| {
            usage(
                format!("an --account scope needs {flag} YYYY-MM-DD"),
                example,
            )
        })?;
        DateDay::parse(text).map(|d| d.0).map_err(|e| {
            usage(
                format!("{flag}: {e}"),
                "pass an inclusive civil date YYYY-MM-DD",
            )
        })
    };
    let account = match account {
        Some(code) => Some((code, day("--from", interval.0)?, day("--to", interval.1)?)),
        None => None,
    };
    let mut vids = Vec::with_capacity(entries.len());
    for text in &entries {
        let bytes = fixed_hex::<16>(text.strip_prefix("E:").unwrap_or(text), "--entry")?;
        vids.push(VId(u128::from_be_bytes(bytes)));
    }
    Ok(BundleScopeArgs {
        state,
        account,
        entries: vids,
    })
}

fn unregistered_unit(unit_code: &str) -> Fail {
    usage(
        format!("unit {unit_code} is not registered in this book"),
        "use an exact unit code from this book's canonical registry",
    )
}

/// The unit of a balance proof or of a bundle's balance, from the units and
/// the postings of the selected checkpoint, the latest one when `state` names
/// none. A proof covers one precision version. A code written alone is the
/// version the account has postings in through the cutoff day; with postings
/// in several, a proof of any one would leave the others out unsaid, so the
/// caller has to name it, and `instead` says how from the versions' names. An
/// account without postings gets the version in force on the cutoff day.
fn resolve_proof_unit(
    book: &mut Book,
    capability: &Capability,
    state: Option<Oid>,
    account_code: &str,
    unit_code: &str,
    effective_through: Option<DateDay>,
    instead: impl Fn(&[String]) -> String,
) -> Result<fa_money::UnitId, Fail> {
    // Only a precision change makes the selected checkpoint's units differ
    // from the head's. A missing state is the export's own refusal.
    let through_seq = if book.unit_cutovers().is_empty() {
        None
    } else {
        book.checkpoints(capability)??
            .into_iter()
            .find(|stored| state.is_none_or(|oid| stored.oid == oid))
            .map(|stored| stored.state.through_seq)
    };
    let units = through_seq.map_or_else(
        || book.context().units.clone(),
        |seq| crate::cli::units_at_known_at(book, seq).into_owned(),
    );
    let last_day = effective_through.unwrap_or(DateDay(i32::MAX));
    let versions = crate::cli::units_named(book, &units, unit_code, last_day);
    let Some(in_force) = versions.last().copied() else {
        return Err(unregistered_unit(unit_code));
    };
    if versions.len() == 1 {
        return Ok(in_force);
    }
    let account = account_vid(book.context().book_id, account_code);
    book.prepare_report_history(capability.holder(), capability, through_seq)??;
    let balances = book.balance_as_of(capability, last_day, through_seq)??;
    let held: Vec<fa_money::UnitId> = versions
        .into_iter()
        .filter(|unit| {
            balances.rows.iter().any(|row| {
                row.account == account
                    && row.unit_id == unit.0
                    && (row.debits != 0 || row.credits != 0)
            })
        })
        .collect();
    match held.as_slice() {
        [] => Ok(in_force),
        [unit] => Ok(*unit),
        several => {
            let names = several
                .iter()
                .map(|unit| crate::cli::registered_unit_spelling(*unit, &units))
                .collect::<Result<Vec<_>, Fail>>()?;
            Err(usage(
                format!(
                    "account {account_code} has postings in {}, and a balance proof covers one precision version",
                    names.join(" and ")
                ),
                instead(&names),
            ))
        }
    }
}

/// The bundle request over `book`: its scope, each `--balance
/// <code>:<UNIT>[:YYYY-MM-DD]`, and `--inline-documents`.
pub(crate) fn bundle_request(
    scope: &BundleScopeArgs<'_>,
    args: &Args,
    book: &mut Book,
    capability: &Capability,
    example: &str,
) -> Result<fa::BundleRequest, Fail> {
    let book_id = book.context().book_id;
    let request_scope = if let Some((code, from, to)) = scope.account {
        fa::BundleScope::Index(fa::ScopeRequest::Account {
            account: account_vid(book_id, code),
            from,
            to,
        })
    } else if !scope.entries.is_empty() {
        fa::BundleScope::Entries(scope.entries.clone())
    } else {
        fa::BundleScope::Prefix
    };
    let mut balances = Vec::new();
    for spec in args.flag_all("--balance") {
        let malformed = || {
            usage(
                format!("--balance {spec}: expected <account-code>:<UNIT>[:YYYY-MM-DD]"),
                example,
            )
        };
        let mut parts = spec.split(':');
        let (Some(code), Some(unit_code)) = (parts.next(), parts.next()) else {
            return Err(malformed());
        };
        let effective_through = parts
            .next()
            .map(|text| {
                DateDay::parse(text).map(|d| d.0).map_err(|e| {
                    usage(
                        format!("--balance {spec}: {e}"),
                        "pass an inclusive civil date YYYY-MM-DD",
                    )
                })
            })
            .transpose()?;
        if parts.next().is_some() || code.is_empty() {
            return Err(malformed());
        }
        // A totals-only proof sums a currency's versions, at the finest scale,
        // under the code alone. There is no version to choose.
        let unit = if args.switch("--totals-only") {
            let day = DateDay(effective_through.unwrap_or(i32::MAX));
            if let Some((currency, _)) = unit_code.split_once("@v") {
                let balance = shell_word(&format!("{code}:{currency}:{day}"));
                return Err(usage(
                    format!(
                        "a totals-only proof covers every precision version of {currency} at once"
                    ),
                    format!("write the code alone: --balance {balance}"),
                ));
            }
            crate::cli::resolve_unit_on(book, unit_code, day)
                .ok_or_else(|| unregistered_unit(unit_code))?
        } else {
            resolve_proof_unit(
                book,
                capability,
                scope.state,
                code,
                unit_code,
                effective_through.map(DateDay),
                |versions| {
                    let day = effective_through
                        .map(|day| format!(":{}", DateDay(day)))
                        .unwrap_or_default();
                    let named: Vec<String> = versions
                        .iter()
                        .map(|version| {
                            format!(
                                "--balance {}",
                                shell_word(&format!("{code}:{version}{day}"))
                            )
                        })
                        .collect();
                    format!("name each version: {}", named.join(" "))
                },
            )?
        };
        balances.push(fa::BalanceRequest {
            account: account_vid(book_id, code),
            unit: unit.0,
            effective_through,
        });
    }
    Ok(fa::BundleRequest {
        scope: request_scope,
        balances,
        inline_documents: args.switch("--inline-documents"),
    })
}

/// `fa bundle produce` (plan §13.2): an evidence bundle over a recorded
/// state's prefix (the default), one account's effective-day interval, or
/// named entries, with optional recomputed balances, and its detached
/// production receipt signed by the book's key. Nothing is written to the
/// book; `fa-verify bundle <file> --key <checkpoint_public_key> --receipt
/// <receipt>` checks both offline.
pub(crate) fn bundle_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.get(1).map(String::as_str) != Some("produce") || args.positional.len() != 2 {
        return Err(usage("bundle has one subcommand: produce", BUNDLE_EXAMPLE));
    }
    if scenario_package::wants_scenario_package(args) {
        return scenario_package::produce(ctx, args);
    }
    for flag in ["--out", "--receipt-out", "--certificate", "--expect"] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("bundle takes only one {flag}"),
                BUNDLE_EXAMPLE,
            ));
        }
    }
    let report_source = args.flag("--certificate");
    if args.flag("--expect").is_some() && report_source.is_none() {
        return Err(usage(
            "--expect selects an independent report request and requires --certificate",
            "fa bundle produce --certificate C:<report-oid> --expect '<JSON>'",
        ));
    }
    let totals_only = args.switch("--totals-only");
    let with_movements = args.switch("--with-movements");
    if with_movements && !totals_only {
        return Err(usage(
            "--with-movements applies only with --totals-only",
            "fa bundle produce --totals-only --balance <account>:<UNIT>:<YYYY-MM-DD> [--with-movements]",
        ));
    }
    if totals_only
        && (report_source.is_some()
            || args.switch("--inline-documents")
            || args.switch("--with-closures")
            || args.switch("--with-connector-proofs")
            || args.switch("--with-signer-proofs")
            || args.flag("--account").is_some()
            || !args.flag_all("--entry").is_empty())
    {
        return Err(usage(
            "--totals-only proves one account balance via --balance <account>:<UNIT>:<YYYY-MM-DD> and cannot be combined with --certificate, --account, --entry, --inline-documents, --with-closures, --with-connector-proofs or --with-signer-proofs",
            "fa bundle produce --totals-only --balance <account>:<UNIT>:<YYYY-MM-DD> [--state <oid|latest>]",
        ));
    }
    let totals_spec = if totals_only {
        let specs = args.flag_all("--balance");
        if specs.len() != 1 {
            return Err(usage(
                "--totals-only requires exactly one --balance <account>:<UNIT>:<YYYY-MM-DD>",
                "fa bundle produce --totals-only --balance 1000:USD:2026-01-31 [--state <oid|latest>]",
            ));
        }
        let mut parts = specs[0].split(':');
        let (Some(code), Some(unit_code), Some(date_text)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return Err(usage(
                "--totals-only --balance requires <account>:<UNIT>:<YYYY-MM-DD>",
                "fa bundle produce --totals-only --balance 1000:USD:2026-01-31",
            ));
        };
        if parts.next().is_some() || code.is_empty() || unit_code.is_empty() {
            return Err(usage(
                "--totals-only --balance requires <account>:<UNIT>:<YYYY-MM-DD>",
                "fa bundle produce --totals-only --balance 1000:USD:2026-01-31",
            ));
        }
        let day = DateDay::parse(date_text).map_err(|e| {
            usage(
                format!("--balance date: {e}"),
                "pass an inclusive civil date YYYY-MM-DD",
            )
        })?;
        Some((code.to_string(), unit_code.to_string(), day.0))
    } else {
        None
    };
    if report_source.is_some()
        && (["--account", "--from", "--to", "--entry", "--balance"]
            .iter()
            .any(|flag| args.flag(flag).is_some())
            || args.switch("--inline-documents")
            || args.switch("--with-closures")
            || args.switch("--with-connector-proofs")
            || args.switch("--with-signer-proofs"))
    {
        return Err(usage(
            "--certificate selects the report's complete journal prefix and cannot be combined with another scope, balances, inline documents, --with-closures, --with-connector-proofs or --with-signer-proofs",
            "fa bundle produce --certificate C:<report-certificate> [--state <oid|latest>] [--out <new.fab> --receipt-out <new-file>]",
        ));
    }
    let scope_args = bundle_scope_args(args, BUNDLE_EXAMPLE)?;
    let output = args.flag("--out");
    let receipt_output = args.flag("--receipt-out");
    if output.is_some() != receipt_output.is_some() {
        return Err(usage(
            "--out and --receipt-out go together: the receipt is the bundle's detached signature",
            BUNDLE_EXAMPLE,
        ));
    }
    for path in [output, receipt_output].into_iter().flatten() {
        if path.is_empty() || path == "-" {
            return Err(usage(
                "--out and --receipt-out name new binary files; - is not an output file",
                "omit both to receive the bundle and its receipt as inline hex",
            ));
        }
    }
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "produce"])?;
    for op in [Op::Read, Op::Produce] {
        fa_policy::require(&capability, op, "producing an evidence bundle")
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_read(&capability, principal, book.context().book_id)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        let reach = if report_source.is_some() {
            fa_policy::Reach {
                observes: capability
                    .known_at_pin()
                    .map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
                ..fa_policy::Reach::whole_book(true)
            }
        } else {
            fa_policy::Reach::whole_book(true)
        };
        fa_policy::reach(&capability, &reach, None)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        Ok(())
    })?;
    let mut request = bundle_request(&scope_args, args, &mut book, &capability, BUNDLE_EXAMPLE)?;
    let mut scope_name = if report_source.is_some() {
        "report"
    } else {
        match &request.scope {
            fa::BundleScope::Prefix => "prefix",
            fa::BundleScope::Index(_) => "account",
            fa::BundleScope::Entries(_) => "entries",
        }
    };
    let state = scope_args.state;
    let mut report_digest = None;
    let mut report_units = None;
    let mut report_base_unit = None;
    let mut equity_diff_request = false;
    let mut native_subledger_request = None;
    let mut external_feed_request = None;
    let mut scenario_math = false;
    let totals_verify_spec = totals_spec
        .as_ref()
        .map(|(code, unit_code, day)| format!("{code}:{unit_code}:{}", DateDay(*day).render()));
    let produced = if let Some(source) = report_source {
        let bytes = crate::notary::read_certificate_bytes(
            &book,
            &ctx.files,
            source,
            principal,
            &capability,
        )?;
        let artifact = fa::ReportArtifact::decode(&bytes)?;
        if args.flag("--expect").is_some()
            && !matches!(
                artifact.family(),
                fa::ReportArtifactFamily::EffectiveDateAging
                    | fa::ReportArtifactFamily::DueDateAging
                    | fa::ReportArtifactFamily::AgingReconciliation
                    | fa::ReportArtifactFamily::AgingPortfolio
                    | fa::ReportArtifactFamily::DueDateAgingReconciliation
                    | fa::ReportArtifactFamily::PolicyCashFlow
                    | fa::ReportArtifactFamily::SplitCashFlow
                    | fa::ReportArtifactFamily::IndirectCashFlow
                    | fa::ReportArtifactFamily::EquityRollForwardDiff
                    | fa::ReportArtifactFamily::NativeSubledger
                    | fa::ReportArtifactFamily::ExternalFeed
            )
        {
            return Err(usage(
                "--expect on bundle produce applies only to an aging, aging reconciliation, aging portfolio, native-subledger or external-feed reconciliation, policy cash-flow, split cash-flow, indirect cash-flow or equity-roll-forward-diff certificate",
                "omit --expect for other portable report families",
            ));
        }
        // Pin the delivered artifact, including an aging report's cutoff and
        // buckets. Its nested OpenItems certificate alone does not name that
        // question and must never become the recipient's --expect value.
        report_digest = Some(hex(artifact.digest()));
        match artifact.family() {
            fa::ReportArtifactFamily::ScenarioDiff => {
                let certificate = fa::ScenarioDiffCertificate::decode(&bytes)?;
                let produced = book.produce_scenario_math_bundle(
                    principal,
                    &capability,
                    state,
                    &certificate,
                )??;
                scenario_math = true;
                scope_name = "conditional_additive_scenario_math";
                request.inline_documents = true;
                produced
            }
            fa::ReportArtifactFamily::NativeSubledger => {
                let expected = crate::notary::native_subledger_bundle_expectation(
                    args,
                    &book,
                    principal,
                    &capability,
                )?;
                let certificate = fa::NativeSubledgerCertificate::decode(&bytes)?;
                let result = book.produce_native_subledger_bundle(
                    principal,
                    &capability,
                    state,
                    &certificate,
                    &expected,
                )??;
                native_subledger_request = Some(expected);
                result
            }
            fa::ReportArtifactFamily::ExternalFeed => {
                let expected = crate::notary::external_feed_bundle_expectation(
                    args,
                    &book,
                    principal,
                    &capability,
                )?;
                let certificate = fa::ExternalFeedCertificate::decode(&bytes)?;
                let result = book.produce_external_feed_bundle(
                    principal,
                    &capability,
                    state,
                    &certificate,
                    &expected,
                )??;
                external_feed_request = Some(expected);
                result
            }
            fa::ReportArtifactFamily::Native => {
                let certificate = artifact.source_certificate();
                if matches!(&certificate.selection, fa::ReportSelection::Statement(_)) {
                    report_units = Some(
                        book.context()
                            .units
                            .iter()
                            .map(|(id, _)| id.0)
                            .collect::<Vec<_>>(),
                    );
                }
                book.produce_report_bundle(principal, &capability, state, certificate)??
            }
            fa::ReportArtifactFamily::EffectiveDateAging => {
                let certificate = fa::AgingCertificate::decode(&bytes)?;
                if let Some(expected) = crate::notary::aging_bundle_expectation(
                    args,
                    &book,
                    principal,
                    &capability,
                    artifact.family(),
                )? {
                    book.replay_effective_date_aging_for(
                        principal,
                        &capability,
                        &certificate,
                        &expected,
                    )??;
                }
                book.produce_aging_bundle(principal, &capability, state, &certificate)??
            }
            fa::ReportArtifactFamily::Lots => {
                let certificate = fa::LotsCertificate::decode(&bytes)?;
                report_base_unit = Some(certificate.base_unit().0);
                book.produce_lots_bundle(principal, &capability, state, &certificate)??
            }
            fa::ReportArtifactFamily::Procedure => {
                let certificate = fa::ProcedureCertificate::decode(&bytes)?;
                book.produce_procedure_report_bundle(principal, &capability, state, &certificate)??
            }
            fa::ReportArtifactFamily::Summary => {
                let certificate = fa::SummaryCertificate::decode(&bytes)?;
                book.produce_summary_bundle(principal, &capability, state, &certificate)??
            }
            fa::ReportArtifactFamily::StatementDiff => {
                let certificate = fa::StatementDiffCertificate::decode(&bytes)?;
                book.produce_statement_diff_bundle(principal, &capability, state, &certificate)??
            }
            fa::ReportArtifactFamily::StatementTrace => {
                let certificate = fa::StatementTraceCertificate::decode(&bytes)?;
                book.produce_statement_trace_bundle(principal, &capability, state, &certificate)??
            }
            fa::ReportArtifactFamily::DueDateAging => {
                let certificate = fa::DueDateAgingCertificate::decode(&bytes)?;
                if let Some(expected) = crate::notary::aging_bundle_expectation(
                    args,
                    &book,
                    principal,
                    &capability,
                    artifact.family(),
                )? {
                    book.replay_due_date_aging_for(
                        principal,
                        &capability,
                        &certificate,
                        &expected,
                    )??;
                }
                book.produce_due_date_aging_bundle(principal, &capability, state, &certificate)??
            }
            fa::ReportArtifactFamily::AgingReconciliation => {
                let expected = crate::notary::reconciliation_bundle_expectation(args, &book)?;
                let certificate = fa::AgingReconciliationCertificate::decode(&bytes)?;
                book.produce_aging_reconciliation_bundle(
                    principal,
                    &capability,
                    state,
                    &certificate,
                    &expected,
                )??
            }
            fa::ReportArtifactFamily::AgingPortfolio => {
                let expected = crate::notary::portfolio_bundle_expectation(
                    args,
                    &book,
                    principal,
                    &capability,
                )?;
                let certificate = fa::aging::portfolio::AgingPortfolioCertificate::decode(&bytes)?;
                book.produce_aging_portfolio_bundle(
                    principal,
                    &capability,
                    state,
                    &certificate,
                    &expected,
                )??
            }
            fa::ReportArtifactFamily::DueDateAgingReconciliation => {
                let expected =
                    crate::notary::due_date_reconciliation_bundle_expectation(args, &book)?;
                let certificate = fa::DueDateAgingReconciliationCertificate::decode(&bytes)?;
                book.produce_due_date_aging_reconciliation_bundle(
                    principal,
                    &capability,
                    state,
                    &certificate,
                    &expected,
                )??
            }
            fa::ReportArtifactFamily::RollForward => {
                let certificate = fa::RollForwardCertificate::decode(&bytes)?;
                book.produce_roll_forward_bundle(principal, &capability, state, &certificate)??
            }
            fa::ReportArtifactFamily::EquityRollForward => {
                let certificate = fa::EquityRollForwardCertificate::decode(&bytes)?;
                book.produce_equity_roll_forward_bundle(
                    principal,
                    &capability,
                    state,
                    &certificate,
                )??
            }
            fa::ReportArtifactFamily::EquityRollForwardDiff => {
                let expected =
                    crate::notary::equity_diff_expectation(args, &book, principal, &capability)?;
                let certificate =
                    artifact
                        .equity_roll_forward_diff_certificate()
                        .ok_or_else(|| {
                            Fail::Internal(
                                "equity comparison artifact has no typed certificate".into(),
                            )
                        })?;
                equity_diff_request = true;
                book.produce_equity_roll_forward_diff_bundle(
                    principal,
                    &capability,
                    state,
                    certificate,
                    &expected,
                )??
            }
            fa::ReportArtifactFamily::CashFlow => {
                let certificate = fa::CashFlowCertificate::decode(&bytes)?;
                book.produce_cash_flow_bundle(principal, &capability, state, &certificate)??
            }
            fa::ReportArtifactFamily::PolicyCashFlow => {
                if args.flag("--expect").is_some() {
                    let expected = crate::notary::parse_report_expectation(
                        args,
                        &book,
                        principal,
                        &capability,
                    )?;
                    book.replay_report_artifact_for_with_history(
                        principal,
                        &capability,
                        &bytes,
                        Some(artifact.digest()),
                        expected.borrowed(),
                    )??;
                }
                let certificate = fa::cash_flow_policy::CashFlowPolicyCertificate::decode(&bytes)?;
                book.produce_cash_flow_policy_bundle(principal, &capability, state, &certificate)??
            }
            fa::ReportArtifactFamily::SplitCashFlow => {
                let (expected, definition) = crate::notary::split_cash_flow_bundle_expectation(
                    args,
                    &book,
                    principal,
                    &capability,
                )?;
                let certificate = fa::cash_flow_split::CashFlowSplitCertificate::decode(&bytes)?;
                book.produce_split_cash_flow_bundle(
                    principal,
                    &capability,
                    state,
                    &certificate,
                    &expected,
                    &definition,
                )??
            }
            fa::ReportArtifactFamily::IndirectCashFlow => {
                let expected = crate::notary::indirect_cash_flow_bundle_expectation(
                    args,
                    &book,
                    principal,
                    &capability,
                )?;
                let certificate = fa::IndirectCashFlowCertificate::decode(&bytes)?;
                book.produce_indirect_cash_flow_bundle(
                    principal,
                    &capability,
                    state,
                    &certificate,
                    &expected,
                )??
            }
            _ => {
                return Err(fa_journal::Refusal::new(
                    fa::notary_code::SCOPE_UNSUPPORTED,
                    fa_journal::exit::REFUSAL,
                    format!(
                        "{} certificates have no independent portable report producer",
                        artifact.family().name(),
                    ),
                    "plan §13.2–§13.6 (every portable report authenticates and recomputes its complete family-specific closure)",
                    "use a supported native, summary or functional trial-balance or statement report, native statement diff or trace, native subledger or external-feed reconciliation, lot schedule, jet.round_amounts v1 procedure, effective-date aging, aging reconciliation or portfolio, roll-forward, equity roll-forward or comparison, direct, policy, split or indirect cash-flow certificate; replay other report families against their original retained book",
                ).into());
            }
        }
    } else if let Some((code, unit_code, day)) = totals_spec {
        scope_name = "totals_only";
        book.produce_totals_only_bundle(
            principal,
            &capability,
            state,
            &code,
            &unit_code,
            day,
            with_movements,
        )??
    } else {
        let extras = fa::BundleExtras {
            closures: args.switch("--with-closures"),
            connector_proofs: args.switch("--with-connector-proofs"),
            signer_proofs: args.switch("--with-signer-proofs"),
            ..fa::BundleExtras::default()
        };
        book.produce_bundle_with(principal, &capability, state, &request, extras)??
    };
    let Some(produced) = produced else {
        return Err(fa_journal::Refusal::new(
            fa::proof::code::PROOF_STATE_UNKNOWN,
            fa_journal::exit::USAGE,
            match state {
                Some(oid) => format!(
                    "accumulator state {} is not on this book's recorded checkpoint chain",
                    hex(&oid.0)
                ),
                None => "the book has no recorded accumulator checkpoint to produce against".into(),
            },
            "plan §13.2 (a bundle is produced against a journaled AccumulatorState)",
            "use fa verify accumulator --json to find a recorded state; the owner can publish one with fa checkpoint create --grant witness",
        )
        .into());
    };
    let max_inline = crate::verbs::registry()
        .map_err(|e| Fail::Internal(e.into()))?
        .daemon
        .max_frame_bytes
        .saturating_sub(32 * 1024)
        / 2;
    if output.is_none() && produced.bundle.bytes.len() + produced.receipt.len() > max_inline {
        return Err(fa_journal::Refusal::new(
            fa::proof::code::PROOF_EXPORT_LIMIT,
            fa_journal::exit::USAGE,
            "the bundle is too large for the inline JSON transport",
            "plan §13.1–§13.3 (complete bundles are never truncated)",
            "the owner can write --out and --receipt-out files; a bound MCP caller must narrow the scope (an account interval or named entries) or drop inline documents",
        )
        .into());
    }
    if let (Some(path), Some(receipt_path)) = (output, receipt_output) {
        write_new(
            &ctx.files.resolve(path),
            path,
            &produced.bundle.bytes,
            "bundle",
            "--out",
        )?;
        write_new(
            &ctx.files.resolve(receipt_path),
            receipt_path,
            &produced.receipt,
            "receipt",
            "--receipt-out",
        )?;
    }
    let public_key = hex(&book.checkpoint_public_key());
    ctx.out.at_book(&book)?;
    let digest = hex(&produced.bundle.digest);
    let verifier = if scenario_math {
        "scenario"
    } else if report_source.is_some() {
        "report"
    } else {
        "bundle"
    };
    let mut verify = match (output, receipt_output) {
        (Some(path), Some(receipt_path)) => {
            format!(
                "fa-verify {verifier} {} --key {public_key} --receipt {}",
                crate::cli::quoted_argument(path),
                crate::cli::quoted_argument(receipt_path)
            )
        }
        _ => format!(
            "write bytes and receipt to files, then: fa-verify {verifier} <bundle-file> --key {public_key} --receipt <receipt-file>"
        ),
    };
    if let Some(digest) = report_digest {
        verify.push_str(&format!(" --expect {digest}"));
    }
    if let Some(balance_spec) = totals_verify_spec {
        verify.push_str(&format!(
            " --balance {}",
            crate::cli::quoted_argument(&balance_spec)
        ));
    }
    if equity_diff_request {
        verify.push_str(" --equity-diff-request <independently-retained-request-file>");
    }
    if scenario_math {
        verify.push_str(" --scenario-request <independently-retained-request-file>");
    }
    if let Some(expected) = &native_subledger_request {
        let known_at = expected.known_at.ok_or_else(|| {
            Fail::Internal("exported native subledger request has no fixed prefix".into())
        })?;
        verify.push_str(&format!(
            " --subledger={} --control-account 0x{:032x} --through {} --known-at {}",
            fa_journal::refusal::command_word(&expected.code),
            expected.control_account.0,
            expected.effective_through.0,
            known_at.0,
        ));
    }
    if let Some(expected) = &external_feed_request {
        let known_at = expected.known_at.ok_or_else(|| {
            Fail::Internal("exported external-feed request has no fixed prefix".into())
        })?;
        verify.push_str(&format!(
            " --external-feed={} --control-account 0x{:032x} --through {} --known-at {}",
            fa_journal::refusal::command_word(&expected.feed),
            expected.control_account.0,
            expected.effective_through.0,
            known_at.0,
        ));
    }
    if let Some(base_unit) = report_base_unit {
        verify.push_str(&format!(" --base-unit {base_unit}"));
    }
    if let Some(units) = &report_units {
        verify.push_str(&format!(
            " --units {}",
            units
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    let unit_premise = if scenario_math {
        "\nSupply the canonical question retained with scenario diff --request-out before delivery. This profile recomputes additive assumed effects over the authenticated fork and exact evidence. Historical planner admission, native marker membership and economic truth are not judged; hypothetical entries are not trunk journal members."
    } else if external_feed_request.is_some() {
        "\nRetain the feed, control account, civil-day cutoff and recorded prefix independently. These flags reproduce the supplied --expect question; compare them with the recipient's original request. Verification recomputes recorded detail and all control effects; source-system completeness and human review independence are not judged."
    } else if native_subledger_request.is_some() {
        "\nRetain the subledger code, control account, civil-day cutoff and recorded prefix independently. These flags reproduce the supplied --expect question; compare them with the recipient's original request before verification."
    } else if equity_diff_request {
        "\nSelect the canonical equity request retained when the comparison was requested (--request-out or verification_request_hex); the delivered bundle cannot choose the recipient's expected frontiers, units, dates or owner-account roles."
    } else if report_units.is_some() {
        "\nConfirm --units against the recipient's complete unit-ID list: the checkpoint authenticates the journal, not genesis unit-table membership or unit labels."
    } else if report_base_unit.is_some() {
        "\nConfirm --base-unit against the recipient's independently expected base currency: this bundle authenticates the lot schedule and relief provenance, but does not authenticate genesis currency policy or prove per-disposal lot-law admission."
    } else {
        ""
    };
    let human = format!(
        "Produced evidence bundle {digest} ({} bytes, scope {scope_name}, {} balance(s)){}.\nVerify it offline: {verify}{unit_premise}",
        produced.bundle.bytes.len(),
        request.balances.len(),
        output.map_or_else(String::new, |path| format!(" in {path}")),
    );
    if produced.connector_proofs_omitted > 0 {
        ctx.out.warn(format!(
            "{} cited document(s) carry a connector's signature that this bundle leaves out, so its recipient cannot check who vouched for them; --with-connector-proofs adds the proofs and discloses the party and account code of every enrolled connector",
            produced.connector_proofs_omitted
        ));
    }
    if produced.signer_proofs_omitted > 0 {
        ctx.out.warn(format!(
            "{} cited document(s) carry a document signer's signature that this bundle leaves out, so its recipient cannot check who signed them; --with-signer-proofs adds the signatures and the witness policy they are checked against, which names the party of every enrolled signer and connector",
            produced.signer_proofs_omitted
        ));
    }
    if produced.signer_proofs_unretained > 0 {
        ctx.out.warn(format!(
            "{} cited document(s) are graded ThirdPartySigned but the book kept no signature for them (graded before signatures were retained), so no bundle can prove who signed them; their recipient sees the grade only as the book recorded it",
            produced.signer_proofs_unretained
        ));
    }
    let inline = |bytes: &[u8]| {
        if output.is_none() {
            s(hex(bytes))
        } else {
            Json::Null
        }
    };
    ctx.out.event(
        "bundle_produced",
        vec![
            ("scope", s(scope_name)),
            ("digest", s(&digest)),
            ("byte_len", Json::Int(produced.bundle.bytes.len() as i128)),
            ("receipt_len", Json::Int(produced.receipt.len() as i128)),
            ("balances", Json::Int(request.balances.len() as i128)),
            ("inline_documents", Json::Bool(request.inline_documents)),
            ("checkpoint_public_key", s(&public_key)),
            (
                "report_units",
                report_units.map_or(Json::Null, |units| {
                    Json::Arr(
                        units
                            .into_iter()
                            .map(|id| Json::Int(i128::from(id)))
                            .collect(),
                    )
                }),
            ),
            ("bytes", inline(&produced.bundle.bytes)),
            ("receipt", inline(&produced.receipt)),
            ("file", output.map_or(Json::Null, s)),
            ("receipt_file", receipt_output.map_or(Json::Null, s)),
            ("verify", s(&verify)),
        ],
        &human,
    );
    Ok(())
}
