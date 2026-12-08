//! An explicit recipient-owned change of checkpoint trust policy.
//!
//! The previous pin and both policies come from the recipient. The candidate
//! supplies neither replacement trust nor a policy document. Both publishers
//! and both witness quorums must sign the very same next-policy body.

use std::ffi::OsString;
use std::path::Path;

use fa_verify::checkpoint::signer_key_id;
use fa_verify::checkpoint::witness::{
    AdvanceStatus, CheckpointRotation, MAX_WITNESS_CONSISTENCY_BYTES,
    MAX_WITNESSED_CHECKPOINT_BYTES, RecipientRotationWindow, RecipientWitnessPolicy,
    WitnessedCheckpoint, verify_checkpoint_rotation, verify_recorded_checkpoint_rotation,
    verify_witnessed_checkpoint,
};
use fa_verify::cli::Output;
use fa_verify::proof::production::MAX_PRODUCTION_BYTES;
use fa_verify::{BundleReport, Grade};

use super::{fixed, quorum, required};
use crate::{Failure, array, hex, object, quote, read_bounded};

const HELP: &str = "Recipient-owned checkpoint policy handoff:
  fa-verify witness rotate --previous PREVIOUS_SIGNED_FILE \\
    --expect-previous-body HEX64 --consistency PROOF --checkpoint NEXT_SIGNED_FILE \\
    --expect-book HEX32 --expect-branch HEX32 --expect-policy OLD_HEX64 \\
    --publisher-key OLD_HEX64 --witness-key OLD_HEX64 [--witness-key OLD_HEX64 ...] \\
    --quorum OLD_N --next-policy NEW_HEX64 --next-publisher-key NEW_HEX64 \\
    --next-witness-key NEW_HEX64 [--next-witness-key NEW_HEX64 ...] --next-quorum NEW_N \\
    --from-seq U64 --until-seq U64 [--recorded-prefix PREFIX] [--json]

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

Optional --recorded-prefix FILE verifies EVERY candidate payload and preserves
the retained recorded-time boundary: appended records must be strictly later
than the previous sequence, even when their effective dates are earlier.
Native v2 payload-complete and v3/v4 balance prefixes are accepted. Envelope-only,
missing, corrupt or backfilled witnesses fail without a tree-only fallback.

Optionally compose a requested evidence bundle under the NEW policy:
  --bundle FILE --expect-scope prefix|account|entries \\
    --expect-documents inline|commitments --expect-receipt publisher|optional
All scope selectors, --receipt, --expect-balance and --expect-no-balances
have the same exact meanings as fa-verify witness bundle. --index-prefix FILE
recomputes an account scope's index from the complete CURRENT payload prefix.
It does not replace --recorded-prefix: these are independent checks. The bundle
must bind the exact rotated checkpoint artifact. Any receipt must be signed
by the NEW publisher; old publishers or witnesses gain no receipt authority.
All bundle predicates and exact requested balances must pass for exit 0.
Incremental index options are not accepted during a policy handoff.

The result is a recipient-authorized trust handoff, not a journaled
WitnessPolicy activation, KeyRotation record, policy-document authentication
or proof of witness authorization. Generic checkpoint signatures bind the
new policy ID; they do not authenticate its interpretation as a key list.
The command never changes files, installs a pin or retires signing keys.
Retain the returned body digest together with the independently chosen NEW
policy outside the producer's rollback domain before using ordinary
fa-verify witness or witness bundle under that new policy.

Inputs are canonical raw bytes, never hex text. All syntax and policy checks
precede file I/O; inputs use their decoder bounds.
Non-UTF-8 file paths are supported. No private keys, book or network are used.
Both checkpoints, consistency, recorded and index witnesses, bundle and receipt
share one 64 MiB budget. Repeated input files count each time. Full-prefix
disclosure needs independent authorization; verification grants no access.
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
    bundle: Option<super::bundle::BundleRequest>,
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
    let mut bundle_options = false;
    let mut index = 1;
    while let Some(argument) = args.get(index) {
        if argument == "--json" {
            current_args.push(argument.clone());
            index += 1;
            continue;
        }
        if argument == "--expect-no-balances" {
            bundle_options = true;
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
        let bundle_option = matches!(
            name,
            "--bundle"
                | "--receipt"
                | "--index-prefix"
                | "--expect-scope"
                | "--expect-account"
                | "--expect-days"
                | "--expect-leaves"
                | "--expect-documents"
                | "--expect-receipt"
                | "--expect-balance"
        );
        bundle_options |= bundle_option;
        if !next
            && !bundle_option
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
                    | "--recorded-prefix"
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
    let (mut current, bundle) = if bundle_options {
        let (anchor, bundle) = super::bundle::parse_for_rotation(&current_args)?;
        (anchor, Some(bundle))
    } else {
        (super::parse(&current_args)?, None)
    };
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
        bundle,
    })
}

fn read(path: &Path, bound: usize, remaining: &mut usize) -> Result<Vec<u8>, Failure> {
    let bytes = read_bounded(path, bound.min(*remaining))?;
    *remaining -= bytes.len();
    Ok(bytes)
}

fn verify(args: &[OsString], json: bool) -> Result<(String, bool), Failure> {
    if args.len() == 2 && matches!(args[1].to_str(), Some("--help" | "-h" | "help")) {
        return Ok((HELP.into(), true));
    }
    let request = parse(args)?;
    let mut remaining = MAX_PRODUCTION_BYTES;
    let previous_bytes = read(
        &request.previous.previous,
        MAX_WITNESSED_CHECKPOINT_BYTES,
        &mut remaining,
    )?;
    let previous = verify_witnessed_checkpoint(&previous_bytes, &request.current.policy)
        .map_err(|error| Failure::verification(error.to_string()))?;
    if previous.signed_checkpoint().body_digest != request.previous.expected_body {
        return Err(Failure::verification(
            "previous checkpoint does not match the independently retained body digest",
        ));
    }
    drop(previous_bytes);
    // The independently retained old pin is authenticated before observing
    // either candidate file. All configured trust was admitted before any I/O.
    let candidate = read(
        &request.current.path,
        MAX_WITNESSED_CHECKPOINT_BYTES,
        &mut remaining,
    )?;
    let proof = read(
        &request.previous.proof,
        MAX_WITNESS_CONSISTENCY_BYTES,
        &mut remaining,
    )?;
    let (rotated, recorded) = if let Some(path) = &request.previous.recorded_prefix {
        let prefix = read(path, MAX_PRODUCTION_BYTES, &mut remaining)?;
        let verified = verify_recorded_checkpoint_rotation(
            &previous,
            &candidate,
            &proof,
            &prefix,
            &request.next_policy,
            request.window,
        )
        .map_err(|error| Failure::verification(error.to_string()))?;
        let facts = super::recorded::from_verified_prefix(
            verified.appended_records(),
            MAX_PRODUCTION_BYTES - remaining,
        );
        (verified.into_rotation(), Some(facts))
    } else {
        let verified = verify_checkpoint_rotation(
            &previous,
            &candidate,
            &proof,
            &request.next_policy,
            request.window,
        )
        .map_err(|error| Failure::verification(error.to_string()))?;
        (verified, None)
    };
    drop(candidate);
    drop(proof);
    let continuity = super::Continuity {
        status: AdvanceStatus::Advanced,
        previous_body: request.previous.expected_body,
        previous_seq: previous.signed_checkpoint().checkpoint.through_seq,
        input_bytes: MAX_PRODUCTION_BYTES - remaining,
        recorded,
    };
    // All checkpoint and recorded-history checks precede receipt, index and
    // bundle I/O. A later predicate failure must not emit a successful handoff.
    let bundle = request
        .bundle
        .as_ref()
        .map(|bundle| {
            super::bundle::verify_for_rotation(bundle, rotated.checkpoint(), &mut remaining)
        })
        .transpose()?;
    let passed = bundle.as_ref().is_none_or(BundleReport::verified);
    let output = render(
        &rotated,
        &previous,
        &request,
        &continuity,
        bundle.as_ref(),
        json,
    );
    if output.len() > MAX_PRODUCTION_BYTES {
        return Err(Failure::verification("rotation report exceeds 64 MiB"));
    }
    Ok((output, passed))
}

pub(super) fn run(args: &[OsString]) -> Output {
    let json = args.iter().any(|argument| argument == "--json");
    match verify(args, json) {
        Ok((report, passed)) => Output {
            exit: if passed { 0 } else { 8 },
            stdout: format!("{report}\n"),
            stderr: if passed {
                String::new()
            } else {
                "fa-verify: rotated bundle did not satisfy every required predicate\n".into()
            },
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
    continuity: &super::Continuity,
    bundle: Option<&BundleReport>,
    json: bool,
) -> String {
    let next = report.checkpoint();
    let signed = next.signed_checkpoint();
    let checkpoint = &signed.checkpoint;
    let previous_signed = previous.signed_checkpoint();
    let passed = bundle.is_none_or(BundleReport::verified);
    let bundle_output = request
        .bundle
        .as_ref()
        .zip(bundle)
        .map(|(request_bundle, report)| {
            super::bundle::render_for_rotation(
                report,
                next,
                request_bundle,
                &request.next_publisher_id,
                Some(continuity),
                json,
            )
        });
    if !json {
        let mut text = format!(
            "{}\nOld publisher and {} distinct witnesses ({} required of {} configured) signed the next-policy body.\nNew publisher and {} distinct witnesses ({} required of {} configured) signed that same body.\nBook {} branch {} advanced from sequence {} to {}, inside [{}, {}).\nPrevious signed body digest: {}.\nNext signed body digest: {}.\nNext policy ID: {}.\n{} unknown signatures were not judged. No pin was written.\nThe next keys were independently supplied by the recipient. This does not authenticate a policy document, register a policy, authorize a witness, retire keys or establish wall-clock validity. Accounting truth and global freshness were not checked.",
            if passed {
                "Verified recipient policy handoff with append-only checkpoint continuity."
            } else {
                "Verification failed: the requested bundle did not satisfy every predicate after the policy handoff."
            },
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
        text.push('\n');
        text.push_str(&super::recorded::human(continuity.recorded.as_ref()));
        if let Some(bundle) = bundle_output {
            text.push('\n');
            text.push_str(&bundle);
        } else {
            text.push_str(
                "\nScope-index derivation and bundle accounting predicates were not checked.",
            );
        }
        return text;
    }
    let mut checks = vec![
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
    ];
    if continuity.recorded.is_some() {
        checks.extend([
            "complete_candidate_payload_prefix",
            "retained_recorded_boundary",
        ]);
    }
    let index_checked = bundle.is_some_and(|report| {
        report.checks.iter().any(|check| {
            check.check == "payload_scope_index_derivation" && matches!(check.grade, Grade::Pass)
        })
    });
    object([
        (
            "event",
            quote(if passed {
                "proof_verified"
            } else {
                "verification_failed"
            }),
        ),
        (
            "proof_kind",
            quote(if bundle.is_some() {
                "witnessed_checkpoint_rotation_bundle"
            } else {
                "witnessed_checkpoint_rotation"
            }),
        ),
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
                checks
                    .into_iter()
                    .map(|name| object([("name", quote(name)), ("status", quote("pass"))])),
            ),
        ),
        (
            "not_judged_signers",
            array(report.not_judged_signers().iter().map(|id| quote(&hex(id)))),
        ),
        ("continuity", quote("advanced")),
        ("continuity_scope", quote("consistency")),
        (
            "recorded_boundary",
            super::recorded::json(continuity.recorded.as_ref()),
        ),
        ("bundle", bundle_output.unwrap_or_else(|| "null".into())),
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
                .into_iter()
                .filter(|name| match *name {
                    "recorded_boundary" => continuity.recorded.is_none(),
                    "index_derivation" => !index_checked,
                    _ => true,
                })
                .map(quote),
            ),
        ),
        ("v", "1".into()),
        ("verified", passed.to_string()),
    ])
}
