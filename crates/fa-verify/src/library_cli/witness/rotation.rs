//! An explicit recipient-owned change of checkpoint trust policy.
//!
//! The previous pin and both policies come from the recipient. The candidate
//! supplies neither replacement trust nor a policy document. Both publishers
//! and both witness quorums must sign the very same next-policy body.

use std::ffi::OsString;

use fa_verify::checkpoint::signer_key_id;
use fa_verify::checkpoint::witness::{
    CheckpointRotation, MAX_WITNESS_CONSISTENCY_BYTES, MAX_WITNESSED_CHECKPOINT_BYTES,
    RecipientRotationWindow, RecipientWitnessPolicy, WitnessedCheckpoint,
    verify_checkpoint_rotation, verify_witnessed_checkpoint,
};
use fa_verify::cli::Output;

use super::{fixed, quorum, required};
use crate::{Failure, array, hex, object, quote, read_bounded};

const HELP: &str = "Recipient-owned checkpoint policy handoff:
  fa-verify witness rotate --previous PREVIOUS_SIGNED_FILE \\
    --expect-previous-body HEX64 --consistency PROOF --checkpoint NEXT_SIGNED_FILE \\
    --expect-book HEX32 --expect-branch HEX32 --expect-policy OLD_HEX64 \\
    --publisher-key OLD_HEX64 --witness-key OLD_HEX64 [--witness-key OLD_HEX64 ...] \\
    --quorum OLD_N --next-policy NEW_HEX64 --next-publisher-key NEW_HEX64 \\
    --next-witness-key NEW_HEX64 [--next-witness-key NEW_HEX64 ...] --next-quorum NEW_N \\
    --from-seq U64 --until-seq U64 [--json]

Obtain BOTH policies, ALL keys, both quorum sizes, the sequence window and
the previous BODY digest independently of the delivered files. The ordinary
--expect-policy, --publisher-key, --witness-key and --quorum describe the OLD
policy. The --next-* options describe the NEW policy. Both policies use the
same independently expected book and branch, and their IDs must differ.

The previous file must satisfy the old policy and match the retained body
digest BEFORE the candidate or proof is read. The candidate must bind the
new policy ID and carry BOTH publisher signatures and BOTH distinct-key
witness quorums over that exact body. A key shared across the policies may
satisfy its role in each; a publisher cannot be its own policy's witness.
Every signature by any configured old or new key must verify. Unknown
signers never count. Each policy permits 1..63 witness keys; the checkpoint
wire format still permits at most 64 signature rows in total.

The candidate sequence must be strictly later than the retained pin and
inside [from-seq, until-seq): from is inclusive, until is exclusive. These
are recipient acceptance bounds in CommitSeq, NOT wall-clock key validity.
An exact append-only consistency proof is always required. Tree continuity
does not establish recorded-time boundaries or scope-index correctness.

The result is a recipient-authorized trust handoff, not a journaled
WitnessPolicy activation, KeyRotation record, policy-document authentication
or proof of witness authorization. Generic checkpoint signatures bind the
new policy ID; they do not authenticate its interpretation as a key list.
The command never changes files, installs a pin or retires signing keys.
Retain the returned body digest together with the independently chosen NEW
policy outside the producer's rollback domain before using ordinary
fa-verify witness or witness bundle under that new policy.

Only raw canonical checkpoint and consistency frames are accepted. All
syntax and policy checks precede file I/O; inputs use their decoder bounds.
Non-UTF-8 file paths are supported. No private keys, book or network are used.
--recorded-prefix and bundle/index options are not accepted by this command.
Exit codes: 0 verified/help; 2 usage/policy; 5 file/output I/O; 8 verification failed.";

struct Request {
    current: super::Request,
    previous: super::AdvanceRequest,
    current_policy_oid: [u8; 32],
    next_policy: RecipientWitnessPolicy,
    next_policy_oid: [u8; 32],
    next_publisher_id: [u8; 32],
    next_witness_count: usize,
    window: RecipientRotationWindow,
}

fn sequence(value: &OsString, name: &str) -> Result<u64, Failure> {
    let text = value
        .to_str()
        .ok_or_else(|| Failure::usage(format!("{name} must be ASCII decimal")))?;
    if text.is_empty() || text.len() > 20 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Failure::usage(format!(
            "{name} requires an unsigned 64-bit decimal sequence"
        )));
    }
    text.parse().map_err(|_| {
        Failure::usage(format!(
            "{name} requires an unsigned 64-bit decimal sequence"
        ))
    })
}

fn parse(args: &[OsString]) -> Result<Request, Failure> {
    // Reuse ordinary witness policy admission without teaching its other
    // commands any rotation flags or alternate trust semantics.
    let mut current_args = vec![OsString::from("witness")];
    let (mut book, mut branch, mut current_policy) = (None, None, None);
    let (mut policy, mut publisher, mut threshold, mut from, mut until) =
        (None, None, None, None, None);
    let mut witnesses = Vec::new();
    let mut index = 1;
    while let Some(argument) = args.get(index) {
        if argument == "--json" {
            current_args.push(argument.clone());
            index += 1;
            continue;
        }
        let name = argument
            .to_str()
            .ok_or_else(|| Failure::usage("unknown witness rotate option"))?;
        let next = matches!(
            name,
            "--next-policy"
                | "--next-publisher-key"
                | "--next-witness-key"
                | "--next-quorum"
                | "--from-seq"
                | "--until-seq"
        );
        if !next
            && !matches!(
                name,
                "--checkpoint"
                    | "--expect-book"
                    | "--expect-branch"
                    | "--expect-policy"
                    | "--publisher-key"
                    | "--witness-key"
                    | "--quorum"
                    | "--previous"
                    | "--expect-previous-body"
                    | "--consistency"
            )
        {
            return Err(Failure::usage(
                "unknown witness rotate option; run fa-verify witness rotate --help",
            ));
        }
        let value = args
            .get(index + 1)
            .ok_or_else(|| Failure::usage(format!("{name} requires a value")))?;
        if value.is_empty() || value.to_str().is_some_and(|s| s.starts_with("--")) {
            return Err(Failure::usage(format!(
                "{name} requires a value; use ./ for paths beginning with --"
            )));
        }
        if !next {
            match name {
                "--expect-book" => book = Some(value),
                "--expect-branch" => branch = Some(value),
                "--expect-policy" => current_policy = Some(value),
                _ => {}
            }
            current_args.extend([argument.clone(), value.clone()]);
        } else if name == "--next-witness-key" {
            if witnesses.len() == 63 {
                return Err(Failure::usage(
                    "at most 63 next-policy witness keys are permitted",
                ));
            }
            witnesses.push(fixed::<32>(value, name)?);
        } else {
            let slot = match name {
                "--next-policy" => &mut policy,
                "--next-publisher-key" => &mut publisher,
                "--next-quorum" => &mut threshold,
                "--from-seq" => &mut from,
                _ => &mut until,
            };
            if slot.replace(value).is_some() {
                return Err(Failure::usage(format!("{name} may be supplied only once")));
            }
        }
        index += 2;
    }
    let mut current = super::parse(&current_args)?;
    let previous = current.advance.take().ok_or_else(|| {
        Failure::usage("rotation requires --previous, --expect-previous-body and --consistency")
    })?;
    let book = fixed::<16>(required(book, "--expect-book")?, "--expect-book")?;
    let branch = fixed::<16>(required(branch, "--expect-branch")?, "--expect-branch")?;
    let current_policy_oid = fixed::<32>(
        required(current_policy, "--expect-policy")?,
        "--expect-policy",
    )?;
    let next_policy_oid = fixed::<32>(required(policy, "--next-policy")?, "--next-policy")?;
    if next_policy_oid == current_policy_oid {
        return Err(Failure::usage(
            "the next policy ID must differ from the retained policy ID",
        ));
    }
    let publisher = fixed::<32>(
        required(publisher, "--next-publisher-key")?,
        "--next-publisher-key",
    )?;
    let threshold = quorum(required(threshold, "--next-quorum")?).map_err(|_| {
        Failure::usage("--next-quorum requires a decimal integer from 1 through 63")
    })?;
    let next_policy = RecipientWitnessPolicy::new(
        book,
        branch,
        next_policy_oid,
        publisher,
        &witnesses,
        threshold,
    )
    .map_err(|error| Failure::usage(format!("next policy: {error}")))?;
    let window = RecipientRotationWindow::new(
        sequence(required(from, "--from-seq")?, "--from-seq")?,
        sequence(required(until, "--until-seq")?, "--until-seq")?,
    )
    .map_err(|error| Failure::usage(error.to_string()))?;
    Ok(Request {
        current,
        previous,
        current_policy_oid,
        next_policy,
        next_policy_oid,
        next_publisher_id: signer_key_id(&publisher),
        next_witness_count: witnesses.len(),
        window,
    })
}

fn verify(args: &[OsString], json: bool) -> Result<String, Failure> {
    if args.len() == 2 && matches!(args[1].to_str(), Some("--help" | "-h" | "help")) {
        return Ok(HELP.into());
    }
    let request = parse(args)?;
    let previous_bytes = read_bounded(&request.previous.previous, MAX_WITNESSED_CHECKPOINT_BYTES)?;
    let previous = verify_witnessed_checkpoint(&previous_bytes, &request.current.policy)
        .map_err(|error| Failure::verification(error.to_string()))?;
    if previous.signed_checkpoint().body_digest != request.previous.expected_body {
        return Err(Failure::verification(
            "previous checkpoint does not match the independently retained body digest",
        ));
    }
    let previous_size = previous_bytes.len();
    drop(previous_bytes);
    // The independently retained old pin is authenticated before observing
    // either candidate file. All configured trust was admitted before any I/O.
    let candidate = read_bounded(&request.current.path, MAX_WITNESSED_CHECKPOINT_BYTES)?;
    let proof = read_bounded(&request.previous.proof, MAX_WITNESS_CONSISTENCY_BYTES)?;
    previous_size
        .checked_add(candidate.len())
        .and_then(|size| size.checked_add(proof.len()))
        .filter(|size| *size <= fa_verify::proof::production::MAX_PRODUCTION_BYTES)
        .ok_or_else(|| Failure::verification("rotation inputs exceed the shared 64 MiB budget"))?;
    let rotated = verify_checkpoint_rotation(
        &previous,
        &candidate,
        &proof,
        &request.next_policy,
        request.window,
    )
    .map_err(|error| Failure::verification(error.to_string()))?;
    Ok(render(&rotated, &previous, &request, json))
}

pub(super) fn run(args: &[OsString]) -> Output {
    let json = args.iter().any(|argument| argument == "--json");
    match verify(args, json) {
        Ok(report) => Output {
            exit: 0,
            stdout: format!("{report}\n"),
            stderr: String::new(),
        },
        Err(error) => Output {
            exit: i32::from(error.exit),
            stdout: if json {
                format!("{}\n", error.json())
            } else {
                String::new()
            },
            stderr: format!("fa-verify: {}\n", error.message),
        },
    }
}

fn policy_report(
    policy: &[u8; 32],
    publisher: &[u8; 32],
    configured: usize,
    required: usize,
    witnesses: &[[u8; 32]],
) -> String {
    object([
        ("policy_oid", quote(&hex(policy))),
        ("publisher_key_id", quote(&hex(publisher))),
        ("configured_witnesses", configured.to_string()),
        ("required_witnesses", required.to_string()),
        (
            "verified_witnesses",
            array(witnesses.iter().map(|id| quote(&hex(id)))),
        ),
    ])
}

fn render(
    report: &CheckpointRotation,
    previous: &WitnessedCheckpoint,
    request: &Request,
    json: bool,
) -> String {
    let next = report.checkpoint();
    let signed = next.signed_checkpoint();
    let checkpoint = &signed.checkpoint;
    let previous_signed = previous.signed_checkpoint();
    if !json {
        return format!(
            "Verified recipient policy handoff with append-only checkpoint continuity.\nOld publisher and {} distinct witnesses ({} required of {} configured) signed the next-policy body.\nNew publisher and {} distinct witnesses ({} required of {} configured) signed that same body.\nBook {} branch {} advanced from sequence {} to {}, inside [{}, {}).\nPrevious signed body digest: {}.\nNext signed body digest: {}.\nNext policy ID: {}.\n{} unknown signatures were not judged. No pin was written.\nThe next keys were independently supplied by the recipient. This does not authenticate a policy document, register a policy, authorize a witness, retire keys or establish wall-clock validity. Recorded-time boundaries, index derivation, accounting truth and global freshness were not checked.",
            report.retiring_witnesses().len(),
            previous.required_witnesses(),
            request.current.witness_count,
            next.witnesses().len(),
            next.required_witnesses(),
            request.next_witness_count,
            hex(&checkpoint.book_id),
            hex(&checkpoint.branch_id),
            previous_signed.checkpoint.through_seq,
            checkpoint.through_seq,
            request.window.from_seq(),
            request.window.until_seq(),
            hex(&previous_signed.body_digest),
            hex(&signed.body_digest),
            hex(&request.next_policy_oid),
            report.not_judged_signers().len(),
        );
    }
    object([
        ("event", quote("proof_verified")),
        ("proof_kind", quote("witnessed_checkpoint_rotation")),
        (
            "anchor",
            object([
                ("source", quote("recipient_owned_policy_handoff")),
                (
                    "retiring_policy",
                    policy_report(
                        &request.current_policy_oid,
                        &request.current.publisher_id,
                        request.current.witness_count,
                        previous.required_witnesses(),
                        report.retiring_witnesses(),
                    ),
                ),
                (
                    "next_policy",
                    policy_report(
                        &request.next_policy_oid,
                        &request.next_publisher_id,
                        request.next_witness_count,
                        next.required_witnesses(),
                        next.witnesses(),
                    ),
                ),
            ]),
        ),
        (
            "checkpoint",
            object([
                ("book_id", quote(&hex(&checkpoint.book_id))),
                ("branch_id", quote(&hex(&checkpoint.branch_id))),
                ("through_seq", quote(&checkpoint.through_seq.to_string())),
                ("leaf_count", quote(&checkpoint.leaf_count.to_string())),
                ("root", quote(&hex(&checkpoint.root))),
                ("body_digest", quote(&hex(&signed.body_digest))),
                ("artifact_oid", quote(&hex(&signed.oid))),
            ]),
        ),
        (
            "previous_pin",
            object([
                ("body_digest", quote(&hex(&previous_signed.body_digest))),
                (
                    "through_seq",
                    quote(&previous_signed.checkpoint.through_seq.to_string()),
                ),
            ]),
        ),
        (
            "rotation_window",
            object([
                ("from_seq", quote(&request.window.from_seq().to_string())),
                ("until_seq", quote(&request.window.until_seq().to_string())),
                ("bounds", quote("inclusive_from_exclusive_until")),
            ]),
        ),
        (
            "checks",
            array(
                [
                    "previous_body_matches_retained_pin",
                    "previous_publisher_and_quorum",
                    "expected_book_and_branch",
                    "distinct_next_policy_id",
                    "next_policy_id_binding",
                    "old_publisher_and_quorum_on_candidate",
                    "new_publisher_and_quorum_on_candidate",
                    "all_configured_signatures",
                    "strictly_later_sequence",
                    "recipient_sequence_window",
                    "append_only_consistency",
                ]
                .map(|name| object([("name", quote(name)), ("status", quote("pass"))])),
            ),
        ),
        (
            "not_judged_signers",
            array(report.not_judged_signers().iter().map(|id| quote(&hex(id)))),
        ),
        ("continuity", quote("advanced")),
        ("continuity_scope", quote("consistency")),
        ("pin_written", "false".into()),
        (
            "not_checked",
            array(
                [
                    "global_freshness",
                    "recorded_boundary",
                    "policy_registration",
                    "policy_document_authentication",
                    "witness_authorization",
                    "key_validity_intervals",
                    "journaled_key_rotation",
                    "organizational_independence",
                    "index_derivation",
                    "accounting_truth",
                    "durable_pin_storage",
                ]
                .map(quote),
            ),
        ),
        ("v", "1".into()),
        ("verified", "true".into()),
    ])
}
