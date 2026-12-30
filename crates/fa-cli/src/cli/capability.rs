//! `fa capability issue|list|show|revoke` (plan §14.2; extracted from `cli.rs`, `fa-r8zg.5`).

use std::io::Read;

use fa::book::{BookError, Entropy};
use fa_journal::{Capability, Refusal, exit};
use fa_model::{EntryClass, Id128};
use fa_money::Amount;
use fa_time::DateDay;
use fgdb_types::CommitSeq;

use crate::args::Args;
use crate::json::{Json, obj, s};

use super::{
    Ctx, Fail, admit_whole_book_read, admit_whole_book_read_class, date_flag, hex, parse_digest,
    parse_vid, unhandled, usage, write_new_output_file,
};

const CLI_CAPABILITY_ISSUANCE_PLAN_FORMAT: &[u8] = b"fa:cli-capability-issuance-plan:v1";
const MAX_CLI_CAPABILITY_ISSUANCE_PLAN_BYTES: usize = fa_policy::capability::MAX_TOKEN_BYTES * 4;

fn encode_issuance_plan_file(
    plan: &fa::CapabilityIssuancePlan,
    token: &fa_policy::CapabilityToken,
) -> Result<Vec<u8>, Fail> {
    let plan_bytes = plan
        .encode()
        .map_err(|e| Fail::Internal(format!("capability issuance plan: {e}")))?;
    let token_bytes = token
        .canonical_bytes()
        .map_err(|e| Fail::Internal(format!("capability token: {e}")))?;
    let mut w = fa_model::Writer::new();
    w.fixed(CLI_CAPABILITY_ISSUANCE_PLAN_FORMAT)
        .bytes(&plan_bytes)
        .bytes(&token_bytes);
    let encoded = w
        .finish()
        .map_err(|e| Fail::Internal(format!("capability issuance plan file: {e}")))?;
    if encoded.len() > MAX_CLI_CAPABILITY_ISSUANCE_PLAN_BYTES {
        return Err(Fail::Internal(
            "capability issuance plan file exceeds its byte limit".into(),
        ));
    }
    Ok(encoded)
}

fn decode_issuance_plan_file(
    bytes: &[u8],
    fix: &str,
) -> Result<(fa::CapabilityIssuancePlan, fa_policy::CapabilityToken), Fail> {
    if bytes.len() > MAX_CLI_CAPABILITY_ISSUANCE_PLAN_BYTES {
        return Err(usage(
            "capability issuance plan exceeds its byte limit",
            fix,
        ));
    }
    let mut r = fa_model::Reader::new(bytes);
    let header: [u8; CLI_CAPABILITY_ISSUANCE_PLAN_FORMAT.len()] = r
        .fixed("header")
        .map_err(|e| usage(format!("invalid capability issuance plan: {e}"), fix))?;
    if header != CLI_CAPABILITY_ISSUANCE_PLAN_FORMAT {
        return Err(usage(
            "capability issuance plan format header mismatch",
            fix,
        ));
    }
    let plan_bytes = r
        .bytes(fa_policy::capability::MAX_TOKEN_BYTES * 2, "plan")
        .map_err(|e| {
            usage(
                format!("invalid capability issuance plan payload: {e}"),
                fix,
            )
        })?;
    let token_bytes = r
        .bytes(fa_policy::capability::MAX_TOKEN_BYTES, "token")
        .map_err(|e| usage(format!("invalid capability issuance plan token: {e}"), fix))?;
    r.finish().map_err(|e| {
        usage(
            format!("invalid capability issuance plan trailer: {e}"),
            fix,
        )
    })?;
    let plan = fa::CapabilityIssuancePlan::decode(plan_bytes)
        .map_err(|e| usage(format!("invalid capability issuance plan: {e}"), fix))?;
    let token = fa_policy::CapabilityToken::decode(token_bytes)
        .map_err(|e| usage(format!("invalid capability token in plan: {e}"), fix))?;
    if token.capability() != &plan.issued {
        return Err(usage(
            "capability issuance plan token does not match the prepared capability",
            fix,
        ));
    }
    Ok((plan, token))
}

/// Issue, inspect or revoke a retained capability under current authority.
pub(super) fn capability_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(1).map(String::as_str) {
        Some("revoke") => {
            let commitment_text = args.require("--commitment", "<64-hex>")?;
            let revoked_commitment = parse_digest(commitment_text, "--commitment")?;
            let capability = ctx.capability(args, &["read"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                if capability.profile() == fa_policy::Profile::Agent {
                    return Err(Fail::Refusal(fa_journal::policy::refusal(
                        &fa_policy::Denial::AgentOnTrunk,
                    )));
                }
                fa_policy::admit_direct_write(&capability)
                    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                admit_whole_book_read_class(
                    book,
                    &capability,
                    &[fa_policy::Op::IssueCapability],
                    "revoking a capability",
                    Some(EntryClass::POLICY_CONTROL),
                )
            })?;
            let default_date = book
                .opening_date()
                .or_else(|| {
                    book.periods(&capability)
                        .ok()
                        .and_then(Result::ok)
                        .and_then(|p| p.first().map(|p| p.start))
                })
                .unwrap_or(DateDay(0));
            let date = date_flag(args, default_date)?;
            // Issuance's default key is the commitment itself. Capability events
            // share (book, principal, key) outcome claims (2dde2be2b), so the
            // revocation needs its own default or the issuer could never revoke.
            let key = args
                .flag("--key")
                .map(|k| k.as_bytes().to_vec())
                .unwrap_or_else(|| {
                    [b"capability-revoke:".as_slice(), &revoked_commitment].concat()
                });
            let default_desc = format!("capability revoke {}", hex(&revoked_commitment));
            let description = args.flag("--description").unwrap_or(&default_desc);
            let revoked =
                book.revoke_capability(capability, revoked_commitment, date, &key, description)??;
            ctx.out
                .at_write(&book, revoked.recorded_at, revoked.already_recorded)?;
            ctx.out.event(
                "capability_revoked",
                vec![
                    (
                        "control_entry",
                        s(format!("{:032x}", revoked.control_entry.0)),
                    ),
                    ("recorded_at", Json::Int(i128::from(revoked.recorded_at.0))),
                    ("already_recorded", Json::Bool(revoked.already_recorded)),
                ],
                &format!(
                    "revoked capability {} at {} ({})",
                    hex(&revoked_commitment),
                    revoked.recorded_at.0,
                    if revoked.already_recorded {
                        "already recorded"
                    } else {
                        "recorded"
                    }
                ),
            );
            Ok(())
        }
        Some("issue") => capability_issue(ctx, args),
        Some("list") => {
            let capability = ctx.capability(args, &["read"])?;
            let book = ctx.books.open_admitted(args, |book| {
                admit_whole_book_read(book, &capability, &[], "listing issued capabilities")
            })?;
            let issued = book.issued_capabilities(&capability)??;
            ctx.out.at_book(&book)?;
            let rows: Vec<Json> = issued.iter().map(issued_json).collect();
            let human = if issued.is_empty() {
                "no capability has been issued in this book".to_string()
            } else {
                issued
                    .iter()
                    .map(|i| {
                        format!(
                            "{} holder {:032x} {} ops [{}] issued at {}{}",
                            hex(&i.commitment),
                            i.capability.holder().0,
                            i.capability.profile().name(),
                            i.capability
                                .ops()
                                .iter()
                                .map(|op| op.name())
                                .collect::<Vec<_>>()
                                .join(","),
                            i.issued_at.0,
                            i.revoked_at
                                .map(|at| format!(", revoked at {}", at.0))
                                .unwrap_or_default()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            ctx.out.event(
                "capabilities_issued",
                vec![("capabilities", Json::Arr(rows))],
                &human,
            );
            Ok(())
        }
        Some("show") => {
            let commitment =
                parse_digest(args.require("--commitment", "<64-hex>")?, "--commitment")?;
            let capability = ctx.capability(args, &["read"])?;
            let book = ctx.books.open_admitted(args, |book| {
                admit_whole_book_read(book, &capability, &[], "showing an issued capability")
            })?;
            let Some(issued) = book.issued_capability(&capability, &commitment)?? else {
                return Err(Refusal::new(
                    fa_journal::refusal::code::CAPABILITY_NOT_ISSUED,
                    exit::SAFETY,
                    format!(
                        "no capability with commitment {} was issued in this book",
                        hex(&commitment)
                    ),
                    "plan §14.2 (issuance is a journaled control entry; bead fa-v62)",
                    "list the book's issued capabilities with `fa capability list --json`",
                )
                .into());
            };
            ctx.out.at_book(&book)?;
            let row = issued_json(&issued);
            ctx.out.event(
                "capability_issued_detail",
                vec![("capability", row)],
                &format!(
                    "capability {} issued at {} to holder {:032x}",
                    hex(&issued.commitment),
                    issued.issued_at.0,
                    issued.capability.holder().0
                ),
            );
            Ok(())
        }
        other => Err(unhandled("capability", other)),
    }
}

/// One journaled issuance as robot data (plan §14.2, fa-v62).
fn issued_json(i: &fa_journal::IssuedCapability) -> Json {
    let cap = &i.capability;
    obj(vec![
        ("commitment", s(hex(&i.commitment))),
        ("control_entry", s(format!("{:032x}", i.control_entry.0))),
        ("holder", s(format!("{:032x}", cap.holder().0))),
        ("issuer", s(format!("{:032x}", cap.issuer().0))),
        ("profile", s(cap.profile().name())),
        (
            "ops",
            Json::Arr(cap.ops().iter().map(|op| s(op.name())).collect()),
        ),
        (
            "ceilings",
            Json::Arr(
                cap.ceilings()
                    .iter()
                    .map(|(unit, max)| {
                        obj(vec![
                            ("unit_id", Json::Int(i128::from(unit.0))),
                            ("max_mantissa", Json::Int(*max)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "daily_totals",
            Json::Arr(
                cap.daily_totals()
                    .iter()
                    .map(|(unit, max)| {
                        obj(vec![
                            ("unit_id", Json::Int(i128::from(unit.0))),
                            ("max_mantissa", Json::Int(*max)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "daily_root",
            cap.daily_root().map_or(Json::Null, |root| s(hex(&root))),
        ),
        (
            "expires_at",
            cap.expires_at()
                .map_or(Json::Null, |at| Json::Int(i128::from(at.0))),
        ),
        (
            "books",
            cap.books().map_or(Json::Null, |books| {
                Json::Arr(books.iter().map(|book| s(book.to_hex())).collect())
            }),
        ),
        (
            "accounts",
            cap.accounts()
                .map_or(Json::Null, |roots| Json::Arr(roots.iter().map(s).collect())),
        ),
        (
            "entities",
            cap.entities().map_or(Json::Null, |entities| {
                Json::Arr(entities.iter().map(s).collect())
            }),
        ),
        (
            "dimensions",
            cap.dimensions().map_or(Json::Null, |dims| {
                obj(dims
                    .iter()
                    .map(|(dim, vals)| (dim.as_str(), Json::Arr(vals.iter().map(s).collect())))
                    .collect())
            }),
        ),
        (
            "periods",
            cap.periods().map_or(Json::Null, |periods| {
                Json::Arr(periods.iter().map(s).collect())
            }),
        ),
        (
            "effective_through",
            cap.effective_bound()
                .map_or(Json::Null, |day| s(day.render())),
        ),
        (
            "known_at_most",
            cap.known_at_pin()
                .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
        ),
        (
            "branch",
            cap.branch().map_or(Json::Null, |branch| s(branch.to_hex())),
        ),
        (
            "redaction",
            cap.redaction()
                .map_or(Json::Null, |contract| Json::Int(i128::from(contract))),
        ),
        ("issued_at", Json::Int(i128::from(i.issued_at.0))),
        (
            "revoked_at",
            i.revoked_at
                .map_or(Json::Null, |at| Json::Int(i128::from(at.0))),
        ),
    ])
}

/// An explicitly selected issuer token supplies exactly its retained
/// capability. It does not create a launch session or add embedded grants;
/// native current admission and issuance still judge every caveat.
fn capability_issuer(ctx: &Ctx<'_>, args: &Args) -> Result<Capability, Fail> {
    const FIX: &str = "fa capability issue --issuer-token <file> --holder <principal> --op <op>... --out <new-file> (drop --as and --grant; the issuer token supplies authority)";
    let paths = args.flag_all("--issuer-token");
    if paths.is_empty() {
        return ctx.capability(args, &["read"]);
    }
    if ctx.authority.is_some() {
        return Err(usage(
            "--issuer-token cannot replace a launch-bound capability",
            "invoke capability issue directly with the issuer token, outside a token-bound session",
        ));
    }
    for flag in ["--as", "--grant"] {
        if args.flag(flag).is_some() {
            return Err(usage(
                format!(
                    "{flag} cannot be combined with --issuer-token: the token fixes the issuer and its operations"
                ),
                FIX,
            ));
        }
    }
    let path = match paths.as_slice() {
        [path] if !path.is_empty() && *path != "-" => *path,
        _ => {
            return Err(usage(
                "--issuer-token names exactly one nonempty token file; stdin is not accepted",
                FIX,
            ));
        }
    };
    let file = std::fs::File::open(ctx.files.resolve(path)).map_err(|e| {
        usage(
            format!("--issuer-token {path}: cannot read the token file: {e}"),
            FIX,
        )
    })?;
    // Files::read_bytes also accepts stdin and reads without a byte bound.
    // Credential input must stop at its canonical token limit before decode.
    let mut bytes = Vec::new();
    file.take((fa_policy::capability::MAX_TOKEN_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            usage(
                format!("--issuer-token {path}: cannot read the token file: {e}"),
                FIX,
            )
        })?;
    if bytes.len() > fa_policy::capability::MAX_TOKEN_BYTES {
        return Err(usage("--issuer-token exceeds the 64 KiB token limit", FIX));
    }
    // Decode verifies the principal derives this holder, the secret proves
    // possession, and the complete capability bytes are canonical. Only the
    // capability leaves this helper; the issuer's secret is never retained.
    let token = fa_policy::CapabilityToken::decode(&bytes)
        .map_err(|e| usage(format!("--issuer-token {path}: {e}"), FIX))?;
    ctx.out.said.borrow_mut().owner_principal = Some(token.principal().to_string());
    ctx.out.said.borrow_mut().issuer_authority = Some(obj(vec![
        ("posture", s("issued-token")),
        ("principal", s(token.principal())),
        ("profile", s(token.capability().profile().name())),
        (
            "ops",
            Json::Arr(
                token
                    .capability()
                    .ops()
                    .iter()
                    .map(|op| s(op.name()))
                    .collect(),
            ),
        ),
    ]));
    Ok(token.capability().clone())
}

/// `fa capability issue` (plan §14.2, bead fa-v62): journal a holder-bound
/// capability for `--holder` under the caller's capability, then write the
/// holder's token (principal, capability, secret) to a new 0600 file. The
/// file is written only after the issuance commits, so a refused issuance
/// leaves no file; the secret is never journaled or printed.
///
/// With `--dry-run [--plan-out <new-file>]`, prepares the exact sealed
/// `proposal_digest` without writing to the book so two independent Human
/// approvers can approve `Op::Restate` issuances (`sod_policy.toml#capability-issue-restate`).
/// With `--plan <file> --approval <vid>... --out <new-file>`, commits that
/// prepared issuance under current issuer authority and dual control.
fn capability_issue(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const FIX: &str = "fa capability issue --holder <principal> --profile agent|preparer|approver|controller|auditor|regulator|investigator|receiver|production|witness|human [--op <op>]... [--ceiling \"1000.00 USD\"]... [--daily-total \"1000.00 USD\"]... [--expires-at <seq>] [--period <code>]... [--effective-through YYYY-MM-DD] [--known-at-most <seq>] [--redaction <contract>] [--account <code>]... [--entity <code>]... [--dimension <dim=value>]... [--branch <32-hex>] [--class <EntryClass>]... [--operator-kind human|agent] [--requires-dry-run] [--book-scope] (--out <new-file> | --dry-run [--plan-out <new-file>]) (--issuer-token <file> or --as <issuer> --grant issue_capability --grant <each issued op>)  OR  fa capability issue --plan <file> --approval <vid> --approval <vid> --out <new-file> (--issuer-token <file> or --as <issuer> --grant issue_capability --grant <each issued op>)";
    let dry_run = args.switch("--dry-run");
    let plan_out = args.flag("--plan-out");
    let raw_approvals = args.flag_all("--approval");

    if let Some(plan_path) = args.flag("--plan") {
        if dry_run || plan_out.is_some() {
            return Err(usage(
                "--plan cannot be combined with --dry-run or --plan-out",
                FIX,
            ));
        }
        for flag in [
            "--holder",
            "--profile",
            "--op",
            "--ceiling",
            "--daily-total",
            "--expires-at",
            "--period",
            "--effective-through",
            "--known-at-most",
            "--redaction",
            "--account",
            "--entity",
            "--dimension",
            "--branch",
            "--class",
            "--operator-kind",
            "--date",
            "--key",
            "--description",
        ] {
            if !args.flag_all(flag).is_empty() {
                return Err(usage(
                    format!(
                        "{flag} cannot be combined with --plan: the prepared plan fixes the capability and proposal"
                    ),
                    FIX,
                ));
            }
        }
        for switch in ["--requires-dry-run", "--book-scope"] {
            if args.switch(switch) {
                return Err(usage(
                    format!(
                        "{switch} cannot be combined with --plan: the prepared plan fixes the capability"
                    ),
                    FIX,
                ));
            }
        }
        if plan_path.is_empty() || plan_path == "-" {
            return Err(usage(
                "--plan names an existing capability issuance plan file; stdin is not accepted",
                FIX,
            ));
        }
        let out_path = args.require("--out", "<new token file>")?.to_string();
        if out_path == "-" {
            return Err(usage(
                "--out names a new token file; the secret is never written to stdout",
                FIX,
            ));
        }
        let approval_vids: Vec<fgdb_types::VId> = raw_approvals
            .iter()
            .map(|id| parse_vid(id, "--approval"))
            .collect::<Result<_, _>>()?;
        let issuer = capability_issuer(ctx, args)?;
        let mut loaded = None;
        let mut book = ctx.books.open_admitted(args, |book| {
            if issuer.profile() == fa_policy::Profile::Agent {
                return Err(Fail::Refusal(fa_journal::policy::refusal(
                    &fa_policy::Denial::AgentOnTrunk,
                )));
            }
            fa_policy::admit_direct_write(&issuer)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            admit_whole_book_read_class(
                book,
                &issuer,
                &[fa_policy::Op::IssueCapability],
                "issuing a capability from a prepared plan",
                Some(EntryClass::POLICY_CONTROL),
            )?;
            if std::fs::symlink_metadata(ctx.files.resolve(&out_path)).is_ok() {
                return Err(usage(
                    format!(
                        "--out {out_path} already exists; an existing file is never overwritten"
                    ),
                    "choose a new --out path for the holder's token",
                ));
            }
            let file = std::fs::File::open(ctx.files.resolve(plan_path)).map_err(|e| {
                usage(
                    format!("--plan {plan_path}: cannot read the issuance plan file: {e}"),
                    FIX,
                )
            })?;
            let mut bytes = Vec::new();
            file.take((MAX_CLI_CAPABILITY_ISSUANCE_PLAN_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .map_err(|e| {
                    usage(
                        format!("--plan {plan_path}: cannot read the issuance plan file: {e}"),
                        FIX,
                    )
                })?;
            loaded = Some(decode_issuance_plan_file(&bytes, FIX)?);
            Ok(())
        })?;
        let (plan, token) = loaded.ok_or_else(|| {
            Fail::Internal("capability issuance plan missing after admission".into())
        })?;
        let approvals: Vec<fa_model::ApprovalRef> = approval_vids
            .into_iter()
            .map(|approval_vid| fa_model::ApprovalRef {
                approval_vid,
                approved_digest: plan.proposal_digest,
            })
            .collect();
        let commitment = plan
            .issued
            .commitment()
            .map_err(|e| Fail::Internal(format!("capability commitment: {e}")))?;
        let token_bytes = token
            .canonical_bytes()
            .map_err(|e| Fail::Internal(format!("capability token: {e}")))?;
        let holder_vid = plan.issued.holder();
        let holder = token.principal().to_string();
        let recorded = book.issue_capability_approved(issuer, &plan, approvals)??;
        write_new_output_file(
            &ctx.files,
            &out_path,
            &token_bytes,
            "capability token",
            "--out",
        )?;
        ctx.out
            .at_write(&book, recorded.recorded_at, recorded.already_recorded)?;
        ctx.out.event(
            "capability_issued",
            vec![
                ("commitment", s(hex(&commitment))),
                (
                    "control_entry",
                    s(format!("{:032x}", recorded.control_entry.0)),
                ),
                ("holder", s(format!("{:032x}", holder_vid.0))),
                ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
                ("already_recorded", Json::Bool(recorded.already_recorded)),
                ("token", s(&out_path)),
            ],
            &format!(
                "issued capability {} to {holder} at {}; token written to {out_path} (keep it 0600; launch fa-mcp with --token {out_path})",
                hex(&commitment),
                recorded.recorded_at.0
            ),
        );
        return Ok(());
    }

    if dry_run {
        if args.flag("--out").is_some() {
            return Err(usage(
                "--dry-run prepares a capability issuance plan and does not write --out; pass --plan-out <new-file> instead",
                FIX,
            ));
        }
        if !raw_approvals.is_empty() {
            return Err(usage(
                "--approval applies only when committing with --plan <file>",
                FIX,
            ));
        }
        if let Some(path) = plan_out
            && (path.is_empty() || path == "-")
        {
            return Err(usage(
                "--plan-out names a new 0600 plan file; the secret is never written to stdout",
                FIX,
            ));
        }
    } else {
        if plan_out.is_some() {
            return Err(usage("--plan-out requires --dry-run", FIX));
        }
        if !raw_approvals.is_empty() {
            return Err(usage(
                "--approval requires --plan <file> prepared by `fa capability issue --dry-run --plan-out <file>`",
                FIX,
            ));
        }
    }

    let holder = args.require("--holder", "<principal>")?.to_string();
    if holder.is_empty() || holder.len() > fa_policy::capability::MAX_TOKEN_PRINCIPAL_BYTES {
        return Err(usage("--holder is a 1..=256-byte principal name", FIX));
    }
    let raw_profile = args.flag("--profile").unwrap_or("agent");
    let (profile, selected_template) = if raw_profile.eq_ignore_ascii_case("human") {
        (fa_policy::Profile::Human, None)
    } else if let Some(template) = fa_policy::ProfileTemplate::from_name(raw_profile) {
        (template.base_profile(), Some(template))
    } else {
        return Err(usage(
            format!("--profile `{raw_profile}` is not an issuable profile or §14.4 template"),
            "--profile agent|preparer|approver|controller|auditor|regulator|investigator|receiver|production|witness|human",
        ));
    };
    let op_names = args.flag_all("--op");
    let ops = if op_names.is_empty() {
        match selected_template {
            Some(template) => template.default_ops().to_vec(),
            None => {
                return Err(usage("an issued capability names at least one --op", FIX));
            }
        }
    } else {
        let mut ops = Vec::with_capacity(op_names.len());
        for name in &op_names {
            ops.push(fa_policy::Op::from_name(name).ok_or_else(|| {
                usage(
                    format!("--op `{name}` is not a registered op"),
                    "`fa capabilities --json` lists the registered ops",
                )
            })?);
        }
        ops
    };
    let out_path = if dry_run {
        None
    } else {
        let path = args.require("--out", "<new token file>")?.to_string();
        if path == "-" {
            return Err(usage(
                "--out names a new token file; the secret is never written to stdout",
                FIX,
            ));
        }
        Some(path)
    };
    let issuer = capability_issuer(ctx, args)?;
    // This command's --branch value is the capability caveat parsed below.
    // Open the issuing book itself; treating the 32-hex caveat as a replay
    // selector would reject every confined capability before it was issued.
    let mut opening = args.clone();
    opening.flags.remove("--branch");
    let mut book = ctx.books.open_admitted(&opening, |book| {
        if issuer.profile() == fa_policy::Profile::Agent {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
        fa_policy::admit_direct_write(&issuer)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        admit_whole_book_read_class(
            book,
            &issuer,
            &[fa_policy::Op::IssueCapability],
            "issuing a capability",
            Some(EntryClass::POLICY_CONTROL),
        )
    })?;
    // Output files are written only after admission/commit; refuse an existing
    // path first, so a grant is never journaled with its secret lost.
    if let Some(path) = out_path.as_deref()
        && std::fs::symlink_metadata(ctx.files.resolve(path)).is_ok()
    {
        return Err(usage(
            format!("--out {path} already exists; an existing file is never overwritten"),
            "choose a new --out path for the holder's token",
        ));
    }
    if let Some(path) = plan_out
        && std::fs::symlink_metadata(ctx.files.resolve(path)).is_ok()
    {
        return Err(usage(
            format!("--plan-out {path} already exists; an existing file is never overwritten"),
            "choose a new --plan-out path for the capability issuance plan",
        ));
    }
    let holder_vid = fa_model::principal_vid(&holder);
    let mut issued = match selected_template {
        Some(template) => {
            Capability::from_template(holder_vid, template, Some(&ops), issuer.holder())
                .map_err(|e| usage(format!("the issued capability: {e}"), FIX))?
        }
        None => Capability::new(holder_vid, profile, &ops, issuer.holder())
            .map_err(|e| usage(format!("the issued capability: {e}"), FIX))?,
    };
    if args.switch("--book-scope")
        || selected_template.is_some_and(|t| t.required_caveats().contains(&"books"))
        || issuer.books().is_some()
    {
        issued = issued
            .for_books(&[book.context().book_id])
            .map_err(|e| usage(format!("--book-scope: {e}"), FIX))?;
    }
    if issuer.operator_kind() == fa_policy::OperatorKind::Agent {
        issued = issued
            .with_operator_kind(fa_policy::OperatorKind::Agent)
            .map_err(|e| usage(format!("inherited operator_kind: {e}"), FIX))?;
    }
    if let Some(raw_kind) = args.flag("--operator-kind") {
        let kind = fa_policy::OperatorKind::from_name(raw_kind).ok_or_else(|| {
            usage(
                format!("--operator-kind `{raw_kind}` must be `human` or `agent`"),
                "--operator-kind human|agent",
            )
        })?;
        issued = issued
            .with_operator_kind(kind)
            .map_err(|e| usage(format!("--operator-kind `{raw_kind}`: {e}"), FIX))?;
    }
    if issuer.has_requires_dry_run_caveat() || args.switch("--requires-dry-run") {
        issued = issued.with_requires_dry_run();
    }
    if let Some(text) = args.flag("--redaction") {
        let contract = text.parse::<u16>().map_err(|_| {
            usage(
                format!("--redaction `{text}` is not a u16 redaction contract id"),
                "--redaction <contract-id> (`redaction_contracts.toml`)",
            )
        })?;
        issued = issued
            .with_redaction(contract)
            .map_err(|e| usage(format!("--redaction `{text}`: {e}"), FIX))?;
    } else if let Some(contract) = issuer.redaction() {
        issued = issued
            .with_redaction(contract)
            .map_err(|e| usage(format!("inherited redaction: {e}"), FIX))?;
    }
    // An account or entity the book lacks would issue a token that reads
    // nothing, and only its holder would find out. An issuer without `read`
    // is not told what the book holds, so its scope is taken as typed.
    let may_read = issuer.holds(fa_policy::Op::Read);
    let accounts = args.flag_all("--account");
    if !accounts.is_empty() {
        if may_read {
            let chart = book.accounts(&issuer)??;
            if let Some(code) = accounts
                .iter()
                .find(|code| !chart.iter().any(|a| a.code == **code))
            {
                let head = book.head(&issuer)??;
                let account = fa_model::account_vid(book.context().book_id, code);
                return Err(fa_journal::Refusal::unknown_account(account, head).into());
            }
        }
        issued = issued
            .for_accounts(&accounts)
            .map_err(|e| usage(format!("--account: {e}"), FIX))?;
    }
    let entities = args.flag_all("--entity");
    if !entities.is_empty() {
        if may_read {
            let spec = book.spec(&issuer)??;
            let declared: Vec<&str> = spec.entities.iter().map(|e| e.code.as_str()).collect();
            if let Some(code) = entities.iter().find(|code| !declared.contains(code)) {
                return Err(fa_journal::Refusal::undeclared_entity(code, &declared).into());
            }
        }
        issued = issued
            .for_entities(&entities)
            .map_err(|e| usage(format!("--entity: {e}"), FIX))?;
    }
    let raw_dimensions = args.flag_all("--dimension");
    if !raw_dimensions.is_empty() {
        let mut grouped: std::collections::BTreeMap<&str, Vec<&str>> =
            std::collections::BTreeMap::new();
        for item in &raw_dimensions {
            let Some((dim, val)) = item.split_once('=') else {
                return Err(usage(
                    format!("--dimension `{item}` must use `<dimension>=<value>` form"),
                    "--dimension cost_center=ENG [--dimension project=P1]",
                ));
            };
            if dim.is_empty() || val.is_empty() {
                return Err(usage(
                    format!("--dimension `{item}` must name both a non-empty dimension and value"),
                    "--dimension cost_center=ENG [--dimension project=P1]",
                ));
            }
            grouped.entry(dim).or_default().push(val);
        }
        let entries: Vec<(&str, &[&str])> = grouped
            .iter()
            .map(|(dim, vals)| (*dim, vals.as_slice()))
            .collect();
        issued = issued
            .for_dimensions(&entries)
            .map_err(|e| usage(format!("--dimension: {e}"), FIX))?;
    }
    if let Some(text) = args.flag("--branch") {
        let branch = if text.len() == 32 && text.is_ascii() {
            let mut raw = [0u8; 16];
            for (i, slot) in raw.iter_mut().enumerate() {
                *slot = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| {
                    usage(
                        format!("--branch `{text}` is not a 32-hex branch id"),
                        "--branch <32-hex>",
                    )
                })?;
            }
            Id128(raw)
        } else {
            return Err(usage(
                format!("--branch `{text}` is not a 32-hex branch id"),
                "--branch <32-hex>",
            ));
        };
        issued = issued
            .on_branch(branch)
            .map_err(|e| usage(format!("--branch `{text}`: {e}"), FIX))?;
    }
    let class_names = args.flag_all("--class");
    if !class_names.is_empty() {
        let mut classes = Vec::with_capacity(class_names.len());
        for name in &class_names {
            classes.push(fa_model::EntryClass::from_name(name).ok_or_else(|| {
                usage(
                    format!("--class `{name}` is not a registered EntryClass"),
                    "`fa capabilities --json` lists the registered entry classes",
                )
            })?);
        }
        issued = issued
            .for_classes(&classes)
            .map_err(|e| usage(format!("--class: {e}"), FIX))?;
    }
    // A daily limit is a root's shared budget, never a fresh allowance for
    // each descendant. The kernel independently checks this lineage at issue.
    for (unit, maximum) in issuer.daily_totals() {
        issued = issued
            .with_daily_total(*unit, *maximum)
            .map_err(|e| usage(format!("inherited daily limit: {e}"), FIX))?;
    }
    if !issuer.daily_totals().is_empty() {
        let root = match issuer.daily_root() {
            Some(root) => root,
            None => issuer
                .commitment()
                .map_err(|e| Fail::Internal(format!("issuer commitment: {e}")))?,
        };
        issued = issued
            .with_daily_root(root)
            .map_err(|e| usage(format!("inherited daily root: {e}"), FIX))?;
    }
    // The kernel refuses every posting under a daily limit in a book that
    // cannot tell its days, so such a capability is refused at its issue. An
    // issuer that may not read the book's genesis leaves it to the kernel.
    if args.flag("--daily-total").is_some()
        && let Ok(spec) = book.spec(&issuer)?
        && spec.time_zone_policy.is_none()
    {
        return Err(usage(
            "--daily-total needs a book with a time zone: this one was created without, and none can be added later, so every posting under the capability would be refused",
            "issue the capability without --daily-total; --ceiling \"1000.00 USD\" bounds each leg of an entry in any book",
        ));
    }
    for text in args.flag_all("--daily-total") {
        let amount = Amount::parse(text, &book.context().units).map_err(|e| {
            usage(format!("--daily-total `{text}`: {e:?}"), "--daily-total \"1000.00 USD\" (an exact positive gross-debit limit for each registered unit)")
        })?;
        issued = issued
            .with_daily_total(amount.unit, amount.mantissa)
            .map_err(|e| usage(format!("--daily-total `{text}`: {e}"), FIX))?;
    }
    for text in args.flag_all("--ceiling") {
        let amount = Amount::parse(text, &book.context().units).map_err(|e| {
            usage(
                format!("--ceiling `{text}`: {e:?}"),
                "--ceiling \"1000.00 USD\" (an exact amount at the unit's scale)",
            )
        })?;
        issued = issued
            .with_ceiling(amount.unit, amount.mantissa)
            .map_err(|e| usage(format!("--ceiling `{text}`: {e}"), FIX))?;
    }
    if let Some(text) = args.flag("--expires-at") {
        let seq = text.parse::<u64>().map_err(|_| {
            usage(
                format!("--expires-at `{text}` is not a commit sequence"),
                "--expires-at <seq> (the token is admitted while the head is below it)",
            )
        })?;
        issued = issued.expiring_at(CommitSeq(seq));
    }
    // Read scope caveats (plan §14.2): judged before any query a holder's
    // read or write constructs, never applied as a result filter.
    let periods = args.flag_all("--period");
    if !periods.is_empty() {
        let calendar = book.periods(&issuer)??;
        if let Some(code) = periods
            .iter()
            .find(|code| !calendar.iter().any(|p| p.code == **code))
        {
            let head = book.head(&issuer)??;
            return Err(fa_journal::Refusal::unknown_period(code, head).into());
        }
        issued = issued
            .for_periods(&periods)
            .map_err(|e| usage(format!("--period: {e}"), FIX))?;
    }
    if let Some(text) = args.flag("--effective-through") {
        let day = DateDay::parse(text).map_err(|e| {
            usage(
                format!("--effective-through `{text}`: {e}"),
                "--effective-through YYYY-MM-DD (the token reaches effective dates on or before it)",
            )
        })?;
        issued = issued.effective_through(day);
    }
    if let Some(text) = args.flag("--known-at-most") {
        let seq = text.parse::<u64>().map_err(|_| {
            usage(
                format!("--known-at-most `{text}` is not a commit sequence"),
                "--known-at-most <seq> (the token reads recorded frontiers at or before it, never the head beyond)",
            )
        })?;
        issued = issued.known_at_most(CommitSeq(seq));
    }
    if let Some(template) = selected_template {
        issued
            .validate_template(template)
            .map_err(|e| usage(format!("the issued `{template}` capability: {e}"), FIX))?;
    }
    let mut secret = [0u8; 32];
    Entropy::production()
        .fill(&mut secret)
        .map_err(BookError::Entropy)?;
    let issued = issued.holder_bound(fa_policy::possession_digest(&secret));
    let token = fa_policy::CapabilityToken::new(holder.clone(), issued.clone(), secret)
        .map_err(|e| Fail::Internal(format!("capability token: {e}")))?;
    let token_bytes = token
        .canonical_bytes()
        .map_err(|e| Fail::Internal(format!("capability token: {e}")))?;
    let commitment = issued
        .commitment()
        .map_err(|e| Fail::Internal(format!("capability commitment: {e}")))?;
    let default_date = book
        .opening_date()
        .or_else(|| {
            book.periods(&issuer)
                .ok()
                .and_then(Result::ok)
                .and_then(|p| p.first().map(|p| p.start))
        })
        .unwrap_or(DateDay(0));
    let date = date_flag(args, default_date)?;
    let key = args
        .flag("--key")
        .map(|k| k.as_bytes().to_vec())
        .unwrap_or_else(|| commitment.to_vec());
    let default_desc = format!("capability issue to {holder}");
    let description = args.flag("--description").unwrap_or(&default_desc);
    if dry_run {
        let plan =
            book.prepare_capability_issuance(issuer, issued.clone(), date, &key, description)??;
        let required_approvals = if issued.holds(fa_policy::Op::Restate) {
            2
        } else {
            0
        };
        if let Some(path) = plan_out {
            let plan_bytes = encode_issuance_plan_file(&plan, &token)?;
            write_new_output_file(
                &ctx.files,
                path,
                &plan_bytes,
                "capability issuance plan",
                "--plan-out",
            )?;
        }
        let op_list: Vec<Json> = issued.ops().iter().map(|op| s(op.name())).collect();
        ctx.out.at_book(&book)?;
        ctx.out.event(
            "capability_issuance_plan",
            vec![
                ("commitment", s(hex(&commitment))),
                ("holder", s(format!("{:032x}", holder_vid.0))),
                ("ops", Json::Arr(op_list)),
                ("plan", plan_out.map_or(Json::Null, s)),
                ("proposal_digest", s(hex(&plan.proposal_digest))),
                ("required_approvals", Json::Int(required_approvals)),
            ],
            &if required_approvals > 0 {
                format!(
                    "prepared capability issuance {} for {holder}; two independent Human approvers approve proposal_digest {} with `fa approve --proposal <digest> --sign-key <key file>`, then commit with `fa capability issue --plan <plan> --approval <vid> --approval <vid> --out <token>`",
                    hex(&commitment),
                    hex(&plan.proposal_digest),
                )
            } else {
                format!(
                    "prepared capability issuance {} for {holder} (proposal_digest {})",
                    hex(&commitment),
                    hex(&plan.proposal_digest),
                )
            },
        );
        return Ok(());
    }
    let out_path = out_path.expect("non-dry-run requires --out");
    let recorded = book.issue_capability(issuer, issued, date, &key, description)??;
    write_new_output_file(
        &ctx.files,
        &out_path,
        &token_bytes,
        "capability token",
        "--out",
    )?;
    ctx.out
        .at_write(&book, recorded.recorded_at, recorded.already_recorded)?;
    ctx.out.event(
        "capability_issued",
        vec![
            ("commitment", s(hex(&commitment))),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control_entry.0)),
            ),
            ("holder", s(format!("{holder_vid:032x}", holder_vid = holder_vid.0))),
            ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
            ("token", s(&out_path)),
        ],
        &format!(
            "issued capability {} to {holder} at {}; token written to {out_path} (keep it 0600; launch fa-mcp with --token {out_path})",
            hex(&commitment),
            recorded.recorded_at.0
        ),
    );
    Ok(())
}
