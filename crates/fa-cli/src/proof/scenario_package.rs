//! `fa bundle produce --scope scenario:<name> --redaction <policy> --period <code>... --claim conditional-arithmetic ...`
//! (plan §9.6, §13.2–§13.3, §15.2; bead `fa-aqt6`).

use fa::{ScenarioPackageRequest, ScenarioPackageSpec, validate_scenario_package_spec};
use fa_model::Oid;
use fa_policy::Op;

use crate::args::Args;
use crate::cli::{Ctx, Fail, hex, usage};
use crate::json::{Json, obj, s};

use super::{fixed_hex, write_new};

const EXAMPLE: &str = "fa bundle produce --scope scenario:<name> --redaction privileged-v2 --period FY2026-P03 --claim conditional-arithmetic [--recipient <id>] [--withhold <oid>]... [--out <new.fab> --receipt-out <new.receipt>] [--request-out <new.req>] [--privilege-manifest-out <new.json>] --json";

const SCENARIO_PACKAGE_FLAGS: [&str; 10] = [
    "--scope",
    "--redaction",
    "--period",
    "--claim",
    "--method",
    "--recipient",
    "--withhold",
    "--expect-request",
    "--request-out",
    "--privilege-manifest-out",
];

const CONFLICTING_FLAGS: [&str; 7] = [
    "--certificate",
    "--expect",
    "--account",
    "--from",
    "--to",
    "--entry",
    "--balance",
];

pub(super) fn wants_scenario_package(args: &Args) -> bool {
    SCENARIO_PACKAGE_FLAGS
        .iter()
        .any(|flag| args.flag(flag).is_some())
        || args.switch("--activity")
}

fn manifest_json(manifest: &fa::ScenarioPrivilegeManifest) -> Json {
    obj(vec![
        ("policy_name", s(&manifest.policy_name)),
        (
            "policy_version",
            Json::Int(i128::from(manifest.policy_version)),
        ),
        ("policy_digest", s(hex(&manifest.policy_digest))),
        ("recipient", s(&manifest.recipient_id)),
        ("scope", s(&manifest.scope)),
        ("claim", s(&manifest.claim)),
        (
            "withheld_fields",
            Json::Arr(
                manifest
                    .withheld_fields
                    .iter()
                    .map(|pin| {
                        obj(vec![
                            ("field_kind", s(&pin.field_kind)),
                            ("target", s(&pin.target)),
                            ("basis", s(&pin.basis)),
                            ("commitment", s(hex(&pin.commitment))),
                            (
                                "withheld_chunks",
                                Json::Arr(
                                    pin.withheld_chunks
                                        .iter()
                                        .map(|c| Json::Int(i128::from(*c)))
                                        .collect(),
                                ),
                            ),
                            ("total_chunks", Json::Int(i128::from(pin.total_chunks))),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

pub(super) fn produce(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    // 1. Refuse conflicting bundle selectors BEFORE opening any book or
    //    reading protected bytes.
    if CONFLICTING_FLAGS
        .iter()
        .any(|flag| args.flag(flag).is_some())
        || args.switch("--inline-documents")
    {
        return Err(usage(
            "privilege-safe scenario production (--scope scenario:<name> --redaction <policy>) cannot be combined with --certificate, --expect, --account, --from, --to, --entry, --balance, or --inline-documents",
            EXAMPLE,
        ));
    }
    for flag in [
        "--scope",
        "--redaction",
        "--claim",
        "--method",
        "--recipient",
        "--state",
        "--expect-request",
        "--out",
        "--receipt-out",
        "--request-out",
        "--privilege-manifest-out",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("bundle produce takes only one {flag}"),
                EXAMPLE,
            ));
        }
    }

    let raw_scope = args.flag("--scope").ok_or_else(|| {
        usage(
            "scenario disclosure options require --scope scenario:<name>",
            EXAMPLE,
        )
    })?;
    let scenario = raw_scope
        .strip_prefix("scenario:")
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            usage(
                format!("--scope `{raw_scope}` is unsupported; expected `scenario:<name>`"),
                EXAMPLE,
            )
        })?
        .to_string();

    let redaction_policy = args
        .flag("--redaction")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            usage(
                "--scope scenario:<name> requires a registered --redaction policy (for example --redaction privileged-v2); for unredacted full-prefix replay use --certificate <C:oid>",
                EXAMPLE,
            )
        })?
        .to_string();

    let periods: Vec<String> = args
        .flag_all("--period")
        .into_iter()
        .map(str::to_string)
        .collect();
    if periods.is_empty() {
        return Err(usage(
            "--scope scenario:<name> requires at least one --period <code>",
            EXAMPLE,
        ));
    }

    let state = match args.flag("--state") {
        None | Some("latest") => None,
        Some(text) => Some(Oid(fixed_hex(text, "--state")?)),
    };

    let mut withhold_documents = Vec::new();
    for text in args.flag_all("--withhold") {
        withhold_documents.push(Oid(fixed_hex(text, "--withhold")?));
    }

    let output = args.flag("--out");
    let receipt_output = args.flag("--receipt-out");
    if output.is_some() != receipt_output.is_some() {
        return Err(usage(
            "--out and --receipt-out go together: the receipt is the package's detached signature",
            EXAMPLE,
        ));
    }
    let request_output = args.flag("--request-out");
    let manifest_output = args.flag("--privilege-manifest-out");
    for (flag, path) in [
        ("--out", output),
        ("--receipt-out", receipt_output),
        ("--request-out", request_output),
        ("--privilege-manifest-out", manifest_output),
    ] {
        if let Some(p) = path
            && (p.is_empty() || p == "-")
        {
            return Err(usage(
                format!("{flag} names a new file; - is not an output file"),
                EXAMPLE,
            ));
        }
    }
    let out_paths: Vec<(&str, std::path::PathBuf)> = [
        ("--out", output),
        ("--receipt-out", receipt_output),
        ("--request-out", request_output),
        ("--privilege-manifest-out", manifest_output),
    ]
    .into_iter()
    .filter_map(|(flag, p)| p.map(|path| (flag, ctx.files.resolve(path))))
    .collect();
    for i in 0..out_paths.len() {
        for j in (i + 1)..out_paths.len() {
            if out_paths[i].1 == out_paths[j].1 {
                return Err(usage(
                    format!(
                        "{} and {} must name distinct output files",
                        out_paths[i].0, out_paths[j].0
                    ),
                    EXAMPLE,
                ));
            }
        }
    }

    let expected_request = match args.flag("--expect-request") {
        Some(path) => {
            let bytes = ctx.files.read_bytes(path)?;
            Some(ScenarioPackageRequest::decode(&bytes)?)
        }
        None => None,
    };

    let recipient_id = args
        .flag("--recipient")
        .unwrap_or("default-recipient")
        .to_string();

    let spec = ScenarioPackageSpec {
        scenario,
        redaction_policy,
        periods,
        activity: args.switch("--activity"),
        claim: args.flag("--claim").map(str::to_string),
        method: args.flag("--method").map(str::to_string),
        recipient_id,
        withhold_documents,
        state,
        expected_request,
    };

    // 2. Validate policy, claim strength, and method pairing BEFORE opening
    //    the book or observing any protected bytes!
    validate_scenario_package_spec(&spec)?;

    // 3. Doctrine 8: authorize read + produce + currency + revocation before
    //    reading protected journal or document bytes.
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "produce"])?;
    for op in [Op::Read, Op::Produce] {
        fa_policy::require(
            &capability,
            op,
            "producing a privilege-safe scenario package",
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_read(&capability, principal, book.context().book_id)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        let reach = fa_policy::Reach {
            observes: capability
                .known_at_pin()
                .map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
            ..fa_policy::Reach::whole_book(true)
        };
        fa_policy::reach(&capability, &reach, None)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        for (flag, resolved) in &out_paths {
            if std::fs::symlink_metadata(resolved).is_ok() {
                return Err(usage(
                    format!(
                        "{flag} output file already exists; an existing path is never overwritten"
                    ),
                    format!("choose a new {flag} path"),
                ));
            }
        }
        Ok(())
    })?;

    // 4. Produce the privilege-safe scenario package.
    let Some(produced) = book.produce_scenario_package(principal, &capability, &spec)?? else {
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
            "plan §13.2 (a package is produced against a journaled AccumulatorState)",
            "use fa verify accumulator --json to find a recorded state; the owner can publish one with fa checkpoint create --grant witness",
        )
        .into());
    };

    let manifest_value = manifest_json(&produced.privilege_manifest);
    let manifest_text = format!("{}\n", manifest_value.render());

    let max_inline = crate::verbs::registry()
        .map_err(|e| Fail::Internal(e.into()))?
        .daemon
        .max_frame_bytes
        .saturating_sub(32 * 1024)
        / 2;
    if output.is_none()
        && produced.bundle.bundle.bytes.len()
            + produced.bundle.receipt.len()
            + produced.request_bytes.len()
            > max_inline
    {
        return Err(fa_journal::Refusal::new(
            fa::proof::code::PROOF_EXPORT_LIMIT,
            fa_journal::exit::USAGE,
            "the scenario package is too large for the inline JSON transport",
            "plan §13.1–§13.3 (complete packages are never truncated)",
            "pass --out, --receipt-out, and --request-out to write binary files directly",
        )
        .into());
    }

    if let (Some(path), Some(receipt_path)) = (output, receipt_output) {
        write_new(
            &ctx.files.resolve(path),
            path,
            &produced.bundle.bundle.bytes,
            "scenario package",
            "--out",
        )?;
        write_new(
            &ctx.files.resolve(receipt_path),
            receipt_path,
            &produced.bundle.receipt,
            "receipt",
            "--receipt-out",
        )?;
    }
    if let Some(path) = request_output {
        write_new(
            &ctx.files.resolve(path),
            path,
            &produced.request_bytes,
            "scenario package request",
            "--request-out",
        )?;
    }
    if let Some(path) = manifest_output {
        write_new(
            &ctx.files.resolve(path),
            path,
            manifest_text.as_bytes(),
            "privilege manifest",
            "--privilege-manifest-out",
        )?;
    }

    let public_key = hex(&book.checkpoint_public_key());
    let digest = hex(&produced.bundle.bundle.digest);
    let request_digest = hex(&produced.request_digest);
    let report_digest = hex(&produced.report_digest);
    let policy_digest = hex(&produced.policy_digest);
    let manifest_digest = hex(&produced.privilege_manifest_digest);

    let req_arg = request_output.map_or_else(
        || "<independently-retained-package-request-file>".to_string(),
        fa_journal::refusal::command_word,
    );
    let verify = match (output, receipt_output) {
        (Some(path), Some(receipt_path)) => format!(
            "fa-verify scenario {} --key {public_key} --receipt {} --package-request {req_arg} --expect-request {request_digest} --json",
            fa_journal::refusal::command_word(path),
            fa_journal::refusal::command_word(receipt_path),
        ),
        _ => format!(
            "write bytes, receipt, and package request to files, then: fa-verify scenario <package-file> --key {public_key} --receipt <receipt-file> --package-request {req_arg} --expect-request {request_digest} --json"
        ),
    };

    let inline = |bytes: &[u8]| {
        if output.is_none() {
            s(hex(bytes))
        } else {
            Json::Null
        }
    };
    let request_inline = if request_output.is_none() {
        s(hex(&produced.request_bytes))
    } else {
        Json::Null
    };

    ctx.out.at_book(&book)?;
    let human = format!(
        "Produced privilege-safe scenario package {digest} ({} bytes, scope {}, policy {} v{}, claim {}, {} withheld field(s)).\nVerify it offline: {verify}",
        produced.bundle.bundle.bytes.len(),
        produced.request.scope,
        produced.policy_name,
        produced.policy_version,
        produced.claim,
        produced.privilege_manifest.withheld_fields.len(),
    );
    ctx.out.event(
        "scenario_package_produced",
        vec![
            ("scope", s(&produced.request.scope)),
            ("policy_name", s(&produced.policy_name)),
            (
                "policy_version",
                Json::Int(i128::from(produced.policy_version)),
            ),
            ("policy_digest", s(&policy_digest)),
            ("method", s(&produced.method)),
            ("claim", s(&produced.claim)),
            ("recipient", s(&produced.recipient_id)),
            ("digest", s(&digest)),
            ("request_digest", s(&request_digest)),
            ("report_digest", s(&report_digest)),
            ("privilege_manifest_digest", s(&manifest_digest)),
            (
                "withheld_count",
                Json::Int(produced.privilege_manifest.withheld_fields.len() as i128),
            ),
            (
                "byte_len",
                Json::Int(produced.bundle.bundle.bytes.len() as i128),
            ),
            (
                "receipt_len",
                Json::Int(produced.bundle.receipt.len() as i128),
            ),
            ("checkpoint_public_key", s(&public_key)),
            ("bytes", inline(&produced.bundle.bundle.bytes)),
            ("receipt", inline(&produced.bundle.receipt)),
            ("request_bytes", request_inline),
            ("privilege_manifest", manifest_value),
            ("file", output.map_or(Json::Null, s)),
            ("receipt_file", receipt_output.map_or(Json::Null, s)),
            ("request_file", request_output.map_or(Json::Null, s)),
            (
                "privilege_manifest_file",
                manifest_output.map_or(Json::Null, s),
            ),
            ("verify", s(&verify)),
        ],
        &human,
    );
    Ok(())
}
