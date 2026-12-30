//! Bank statement intake, exact proposals and immutable confirmations.
//!
//! The shared facade owns the retained parser/account binding and checks the
//! complete evidence closure on every match. This surface supplies no grades,
//! inferred exchange rates or balancing entries. Confirmation is explicit.

use std::collections::{BTreeMap, BTreeSet};

use fa::bank::{
    BankCashAmounts, BankConfirmationRequest, BankDecisionRef, BankFormat, BankImportManifest,
    BankImportRequest, BankMatchRecorded, BankMatchRequest, BankPreviewReplay, BankPreviewRequest,
    BankReconciliationProgress, BankReconciliationRecorded, BankReconciliationRequest,
    BankReconciliationState, BankStatusRequest, BankUnmatchRecorded, BankUnmatchRequest,
};
use fa_model::{Oid, account_vid};
use fa_money::{Amount, Side};
use fa_policy::Op;

use crate::args::Args;
use crate::cli::{Ctx, Fail, hex, known_at_read_flag, untrusted_text_json, usage};
use crate::json::{Json, obj, s};

mod layout;
mod outstanding;
mod selection;

pub(crate) use selection::drafted_proposals;
use selection::{PROPOSE_EXAMPLE, SETTING_EXAMPLE};

const DRAFT_IMPORT_EXAMPLE: &str = "fa bank import - --draft march --instrument OPERATING --bank-format camt053 --json < march.xml";
const DRAFT_READ_EXAMPLE: &str = "fa bank match --draft march --instrument OPERATING --import draft:<manifest_oid> --grant privileged --json";

const IMPORT_EXAMPLE: &str = "fa bank import <statement|-> --bank-format camt053|camt052|bai2|ofx|mt940|csv|plaid-sync (--account <cash-account-code> | --instrument <bank-code>) [--layout <JSON-file|inline-JSON>] [--previous-import <manifest_oid> --grant privileged] [--expect-manifest <manifest_oid>] --json";
const FETCH_EXAMPLE: &str = "fa bank fetch --connector plaid --connector-account <id> --since YYYY-MM-DD (--account <cash-account-code> | --instrument <bank-code>) [--previous-import <manifest_oid> --grant privileged] [--expect-manifest <manifest_oid>] --json (runs the host's `fwc` connector and retains its plaid-sync payload)";
const MATCH_EXAMPLE: &str = "fa bank match --import <manifest_oid> --grant privileged [--draft <name> [--instrument <bank-code>]] [--date-window <days>] [--as-known-at HEAD|<seq>|<RFC3339>] --json (embedded-owner CLI with explicit full-source authority)";
const PREVIEW_EXAMPLE: &str = "fa bank match - --bank-format camt053 --draft <name> --instrument <bank-code> [--previous-import <prior_manifest_oid> --grant privileged] [--as-known-at <seq> --expect-manifest <manifest_oid>] --json < statement.xml (supply bytes for review only, without --import)";
const CONFIRM_EXAMPLE: &str = "fa bank confirm --import <manifest_oid> --line-ordinal <ordinal> --proposal-digest <hex64> --source-known-at <seq> --proposer <hex32> --date-window <days> --grant privileged --json (use the exact confirmation_command printed by bank match)";
const STATUS_EXAMPLE: &str = "fa bank status --import <manifest_oid> --grant privileged [--as-known-at HEAD|<seq>|<RFC3339>] --json";
const HISTORY_EXAMPLE: &str = "fa bank history [--account <code>] [--import <manifest_oid>] [--as-known-at HEAD|<seq>] --json";
const UNMATCH_EXAMPLE: &str = "fa bank unmatch --match <hex32> --digest <hex64> --reason \"<why the match is wrong>\" --yes --json";
const RECONCILE_EXAMPLE: &str = "fa bank reconcile --import <manifest_oid> --source-known-at <reviewed-seq> [--outstanding <entry-vid>:<leg-ordinal>:<entry-digest>]... --grant privileged --yes --json";
const RECONCILIATION_EXAMPLE: &str =
    "fa bank reconciliation --import <manifest_oid> [--as-known-at HEAD|<seq>] --json";

pub(crate) fn bank_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let sub = args.positional.get(1).map(String::as_str);
    let draft_import = args.flag("--bank-format") == Some("camt053")
        && args
            .flag("--instrument")
            .is_some_and(|code| !code.trim().is_empty())
        && args.flag("--account").is_none()
        && args.flag("--previous-import").is_none()
        && args.flag("--layout").is_none();
    if sub == Some("confirm")
        && args
            .flag("--import")
            .is_some_and(|s| s.starts_with("draft:"))
    {
        return Err(usage(
            "bank confirm cannot use a draft: receipt",
            "ask an authorized reviewer to verify the draft and promote any required postings. A separate bank import of the original statement with --expect-manifest must exist. Run bank match on that import without --draft and use its fresh confirmation command for a unique match",
        ));
    }
    if args.flag("--draft").is_some() && sub == Some("import") && !draft_import {
        return Err(usage(
            "--draft requires bank match or an unlinked CAMT.053 import with --instrument",
            DRAFT_IMPORT_EXAMPLE,
        ));
    }
    for flag in [
        "--draft",
        "--instrument",
        "--bank-format",
        "--account",
        "--previous-import",
        "--expect-manifest",
        "--layout",
        "--import",
        "--date-window",
        "--as-known-at",
        "--line-ordinal",
        "--proposal-digest",
        "--source-known-at",
        "--proposer",
        "--match",
        "--digest",
        "--connector",
        "--connector-account",
        "--since",
        "--reason",
        "--proposal",
        "--allow",
        "--key",
    ] {
        one_flag(
            args,
            flag,
            match sub {
                Some("fetch") => FETCH_EXAMPLE,
                Some("match") if args.flag("--bank-format").is_some() => PREVIEW_EXAMPLE,
                Some("match") => MATCH_EXAMPLE,
                Some("propose") => PROPOSE_EXAMPLE,
                Some("self-confirmation") => SETTING_EXAMPLE,
                Some("confirm") if args.flag("--proposal").is_some() => selection::CONFIRM_EXAMPLE,
                Some("confirm") => CONFIRM_EXAMPLE,
                Some("status") => STATUS_EXAMPLE,
                Some("history") => HISTORY_EXAMPLE,
                Some("unmatch") => UNMATCH_EXAMPLE,
                Some("reconcile") => RECONCILE_EXAMPLE,
                Some("reconciliation") => RECONCILIATION_EXAMPLE,
                _ => IMPORT_EXAMPLE,
            },
        )?;
    }
    if args.switch("--dry-run") {
        return Err(usage(
            "bank does not support --dry-run; match, status and history already read without publishing",
            "review bank match before explicitly confirming its exact selected proposal",
        ));
    }
    match args.positional.get(1).map(String::as_str) {
        Some("import") => import(ctx, args),
        Some("fetch") => fetch(ctx, args),
        Some("match") => match_statement(ctx, args),
        Some("propose") => selection::propose(ctx, args),
        Some("confirm") if args.flag("--proposal").is_some() => selection::confirm(ctx, args),
        Some("confirm") => confirm_statement(ctx, args),
        Some("self-confirmation") => selection::self_confirmation(ctx, args),
        Some("status") => confirmation_status(ctx, args),
        Some("history") => match_history(ctx, args),
        Some("unmatch") => unmatch_statement(ctx, args),
        Some("reconcile") => reconcile_statement(ctx, args),
        Some("reconciliation") => reconciliation_status(ctx, args),
        _ => Err(usage(
            "bank has the subcommands import, fetch, match, propose, confirm, self-confirmation, unmatch, history, status, reconcile and reconciliation",
            IMPORT_EXAMPLE,
        )),
    }
}

fn one_flag<'a>(args: &'a Args, flag: &str, example: &str) -> Result<Option<&'a str>, Fail> {
    if args.flag_all(flag).len() > 1 {
        return Err(usage(format!("bank takes only one {flag}"), example));
    }
    Ok(args.flag(flag))
}

fn required<'a>(args: &'a Args, flag: &str, example: &str) -> Result<&'a str, Fail> {
    one_flag(args, flag, example)?
        .filter(|value| !value.is_empty())
        .ok_or_else(|| usage(format!("bank requires {flag}"), example))
}

/// A complete 32-hex identity, never a shortened one.
fn exact_vid(
    text: &str,
    flag: &str,
    message: &str,
    example: &str,
) -> Result<fgdb_types::VId, Fail> {
    if text.len() != 32 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(usage(message, example));
    }
    crate::cli::parse_vid(text, flag)
}

/// The numeric prefix of a metadata read, parsed before the book opens; such
/// a read needs no timestamp resolver. `None` is the head.
fn metadata_prefix(args: &Args, example: &str) -> Result<Option<fgdb_types::CommitSeq>, Fail> {
    match one_flag(args, "--as-known-at", example)? {
        None | Some("HEAD") => Ok(None),
        Some(value) => value
            .parse::<u64>()
            .map(|seq| Some(fgdb_types::CommitSeq(seq)))
            .map_err(|_| {
                usage(
                    "--as-known-at must be HEAD or a numeric commit sequence",
                    example,
                )
            }),
    }
}

fn admit(capability: &fa_policy::Capability, import: bool) -> Result<(), Fail> {
    for op in [Op::Read, Op::Reconcile] {
        fa_policy::require(capability, op, "working with bank statements")
            .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))?;
    }
    if import {
        fa_policy::require(capability, Op::Post, "importing bank evidence")
            .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))?;
    }
    fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None)
        .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))
}

fn admit_human_writer(
    book: &fa::Book,
    capability: &fa_policy::Capability,
    rule: &str,
) -> Result<(), Fail> {
    fa_policy::admit_direct_write(capability)
        .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))?;
    book.read_scope(capability.holder(), capability)??;
    let profile = capability.sod_profile();
    if profile != fa_policy::Profile::Human {
        return Err(Fail::Refusal(fa_journal::policy::refusal(
            &fa_policy::Denial::ApproverProfile {
                rule: rule.into(),
                approver: capability.holder(),
                profile,
                allowed: vec!["Human".into()],
            },
        )));
    }
    Ok(())
}

fn money(mantissa: i128, unit: fa_money::UnitId, book: &fa::Book) -> Result<Json, Fail> {
    render_amount(mantissa, unit, book).map(s)
}

fn render_amount(mantissa: i128, unit: fa_money::UnitId, book: &fa::Book) -> Result<String, Fail> {
    Amount::new(unit, mantissa)
        .try_render(&book.context().units)
        .map_err(|e| {
            Fail::Book(fa::BookError::Kernel(fa_journal::KernelError::Corrupt(
                format!("bank result has an unrenderable exact amount: {e}"),
            )))
        })
}

fn cash_amounts_json(
    amounts: BankCashAmounts,
    unit: fa_money::UnitId,
    book: &fa::Book,
) -> Result<Json, Fail> {
    Ok(obj(vec![
        ("inflow", money(amounts.inflow, unit, book)?),
        ("outflow", money(amounts.outflow, unit, book)?),
    ]))
}

fn progress_json(
    progress: &BankReconciliationProgress,
    unit: fa_money::UnitId,
    book: &fa::Book,
) -> Result<Json, Fail> {
    Ok(obj(vec![
        (
            "confirmed",
            cash_amounts_json(progress.confirmed, unit, book)?,
        ),
        (
            "occupied",
            cash_amounts_json(progress.occupied, unit, book)?,
        ),
        (
            "remaining",
            cash_amounts_json(progress.remaining, unit, book)?,
        ),
        (
            "proposed",
            cash_amounts_json(progress.proposed, unit, book)?,
        ),
        (
            "unmatched",
            cash_amounts_json(progress.unmatched, unit, book)?,
        ),
        (
            "outstanding",
            cash_amounts_json(progress.outstanding, unit, book)?,
        ),
        (
            "all_statement_lines_confirmed",
            Json::Bool(progress.all_statement_lines_confirmed),
        ),
        (
            "closing_balances_equal",
            Json::Bool(progress.closing_balances_equal),
        ),
    ]))
}

fn predecessor_json(manifest: &BankImportManifest, book: &fa::Book) -> Result<Json, Fail> {
    let Some(previous) = &manifest.predecessor else {
        return Ok(Json::Null);
    };
    Ok(obj(vec![
        ("manifest_oid", s(hex(&previous.manifest_oid.0))),
        ("manifest_commit", s(hex(&previous.manifest_commit))),
        ("statement_oid", s(hex(&previous.statement_oid.0))),
        ("statement_commit", s(hex(&previous.statement_commit))),
        ("import_run", s(format!("{:032x}", previous.import_run.0))),
        ("receipt_hash", s(hex(&previous.receipt_hash))),
        ("recorded_at", Json::Int(i128::from(previous.recorded_at.0))),
        (
            "sequence_number",
            Json::Int(i128::from(previous.sequence_number)),
        ),
        ("statement_date", s(previous.statement_date.render())),
        (
            "closing_balance",
            money(previous.closing_balance, manifest.unit, book)?,
        ),
    ]))
}

/// Where a statement's bytes come from.
enum Source<'a> {
    /// A statement file, or `-` for stdin (`bank import`).
    File(&'a str),
    /// The host's `fwc` connector, run as a supervised subprocess
    /// (`bank fetch`): its robot payload is the statement.
    Fwc {
        connector: &'a str,
        account: &'a str,
        since: fa_time::DateDay,
    },
}

fn previous_manifest(args: &Args) -> Result<Option<Oid>, Fail> {
    args.flag("--previous-import")
        .map(|value| crate::document::hex32(value, "--previous-import").map(Oid))
        .transpose()
}

fn expected_manifest(args: &Args) -> Result<Option<Oid>, Fail> {
    args.flag("--expect-manifest")
        .map(|value| {
            crate::document::hex32(value, "--expect-manifest")
                .map(Oid)
                .map_err(|_| {
                    usage(
                        "--expect-manifest requires a 64-hex manifest OID",
                        "copy manifest_oid from the reviewed bank match result",
                    )
                })
        })
        .transpose()
}

fn import(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let (path, format) = match args.positional.as_slice() {
        [_, _, path] => {
            let name = required(args, "--bank-format", IMPORT_EXAMPLE)?;
            let format = BankFormat::parse_name(name).ok_or_else(|| {
                usage(format!("unsupported bank format `{name}`"), IMPORT_EXAMPLE)
            })?;
            (path, format)
        }
        [_, _, profile, path] if profile == "camt" => {
            let format = match args.flag("--bank-format") {
                Some("camt052") => BankFormat::Camt052,
                Some("camt053") => BankFormat::Camt053,
                _ => {
                    return Err(usage(
                        "import camt requires --bank-format camt052 or camt053",
                        "select camt052 for an intraday account report or camt053 for an account statement",
                    ));
                }
            };
            (path, format)
        }
        [_, _, profile, path] if matches!(profile.as_str(), "qbo" | "ofx" | "bai2") => {
            if args.flag("--bank-format").is_some() {
                return Err(usage(
                    format!("import {profile} already selects the bank parser"),
                    "omit --bank-format and name the statement and its cash account",
                ));
            }
            (
                path,
                if profile == "bai2" {
                    BankFormat::Bai2
                } else {
                    BankFormat::Ofx
                },
            )
        }
        _ => {
            return Err(usage(
                "bank import requires one statement file (or - for stdin)",
                IMPORT_EXAMPLE,
            ));
        }
    };
    statement(ctx, args, format, Source::File(path))
}

/// `bank fetch` (plan §9.5; fa-lzrn): run the host's `fwc` connector for a
/// Plaid account's `transactions_sync` since a date, then retain and parse
/// its payload exactly as `bank import --bank-format plaid-sync` does. The
/// fetch runs only after the capability is admitted; a missing or failing
/// `fwc` did not run (exit 4) and nothing is written.
fn fetch(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "bank fetch takes no statement file: the connector's payload is the statement",
            FETCH_EXAMPLE,
        ));
    }
    let connector = required(args, "--connector", FETCH_EXAMPLE)?;
    if connector != "plaid" {
        return Err(usage(
            format!(
                "connector `{connector}` has no bank feed parser in this build; plaid is the one"
            ),
            FETCH_EXAMPLE,
        ));
    }
    let account = required(args, "--connector-account", FETCH_EXAMPLE)?;
    let since_text = required(args, "--since", FETCH_EXAMPLE)?;
    let since = fa_time::DateDay::parse(since_text).map_err(|e| {
        usage(
            format!("--since `{since_text}`: {e:?}"),
            "--since YYYY-MM-DD",
        )
    })?;
    statement(
        ctx,
        args,
        BankFormat::PlaidSync,
        Source::Fwc {
            connector,
            account,
            since,
        },
    )
}

/// The host path check and the parser must agree on whether a layout is data.
pub(crate) fn inline_layout(input: &str) -> bool {
    input.trim_start().starts_with('{')
}

/// Both file and connector intake bind one ledger destination.
fn statement(
    ctx: &mut Ctx<'_>,
    args: &Args,
    format: BankFormat,
    source: Source<'_>,
) -> Result<(), Fail> {
    let example = match &source {
        Source::File(_) => IMPORT_EXAMPLE,
        Source::Fwc { .. } => FETCH_EXAMPLE,
    };
    let account_code = args.flag("--account");
    let instrument = args.flag("--instrument");
    if !matches!((account_code, instrument),
        (Some(code), None) | (None, Some(code)) if !code.trim().is_empty()
    ) {
        return Err(usage(
            "supply exactly one nonempty --account or --instrument",
            example,
        ));
    }
    let layout_input = one_flag(args, "--layout", IMPORT_EXAMPLE)?;
    if layout_input.is_some() && format != BankFormat::Csv {
        return Err(usage("--layout requires --bank-format csv", IMPORT_EXAMPLE));
    }
    if layout_input == Some("-") {
        return Err(usage(
            "--layout takes an inline JSON object or a JSON file; stdin belongs to the statement",
            IMPORT_EXAMPLE,
        ));
    }
    let previous_manifest = previous_manifest(args)?;
    let expected_manifest = expected_manifest(args)?;
    let draft = args.flag("--draft");
    if draft.is_some_and(|name| name.trim().is_empty()) {
        return Err(usage(
            "bank import requires a nonempty --draft",
            DRAFT_IMPORT_EXAMPLE,
        ));
    }
    let capability = ctx.capability(args, &["read", "post", "reconcile"])?;
    admit(&capability, true)?;
    let max_statement_bytes = if draft.is_some() {
        statement_limit()?.min(fa_journal::draft::bank::MAX_XML_BYTES as u64)
    } else {
        statement_limit()?
    };
    let mut csv_layout = None;
    let mut bytes = None;
    let mut target = None;
    // Current authority precedes response metadata as well as source input,
    // and input/layout validation precedes committing an AccessEvent.
    // The import kernel checks authority again and retains its publication witnesses.
    let mut book = ctx.books.open_admitted(args, |book| {
        if let Some(name) = draft {
            let code = required(args, "--instrument", DRAFT_IMPORT_EXAMPLE)?;
            target = Some(book.draft_bank_target(&capability, name, code)??);
        } else if let Some(code) = instrument {
            target = Some(book.bank_import_target(&capability, code)??);
        } else {
            book.preflight_intake(&capability, fa::IntakeAction::BankImport)??;
        }
        csv_layout = layout_input
            .map(|input| {
                if inline_layout(input) {
                    layout::parse(input)
                } else {
                    let bytes = crate::intake::read_document_with_limit(
                        &ctx.files,
                        input,
                        fa_model::bank_csv::MAX_LAYOUT_BYTES as u64,
                    )?;
                    let text = core::str::from_utf8(&bytes)
                        .map_err(|_| usage("bank CSV layout must be UTF-8 JSON", IMPORT_EXAMPLE))?;
                    layout::parse(text)
                }
            })
            .transpose()?;
        let loaded = match source {
            Source::File(path) => {
                crate::intake::read_document_with_limit(&ctx.files, path, max_statement_bytes)?
            }
            Source::Fwc {
                connector,
                account,
                since,
            } => {
                let payload = fa_formats::fwc::fetch_fwc_payload(
                    std::path::Path::new("fwc"),
                    connector,
                    account,
                    since,
                )
                .map_err(|error| match error {
                    fa_formats::fwc::FwcSubprocessError::Environment(refusal) => {
                        Fail::Environment(format!(
                            "`fwc` did not run: {}; install flywheel_connectors (`fwc` on PATH), or import a saved payload with fa bank import <file> --bank-format plaid-sync",
                            refusal.message
                        ))
                    }
                    fa_formats::fwc::FwcSubprocessError::Format(error) => usage(
                        format!("the fwc payload: {error}"),
                        "rerun fa bank fetch, or import a saved payload with fa bank import <file> --bank-format plaid-sync",
                    ),
                })?;
                if payload.len() as u64 > max_statement_bytes {
                    return Err(usage(
                        format!(
                            "the fwc payload is {} bytes, over the {max_statement_bytes}-byte statement limit",
                            payload.len()
                        ),
                        "fetch a shorter --since window",
                    ));
                }
                payload.into_bytes()
            }
        };
        bytes = Some(loaded);
        Ok(())
    })?;
    let bytes = bytes.expect("statement bytes loaded in open_admitted");
    let (account, account_code) = match &target {
        Some(target) => (target.account, target.account_code.as_str()),
        None => {
            let code = account_code.expect("validated account selector");
            (account_vid(book.context().book_id, code), code)
        }
    };
    let request = BankImportRequest {
        account,
        format,
        bytes,
        previous_manifest,
        expected_manifest,
    };
    if let Some(name) = draft {
        let code = required(args, "--instrument", DRAFT_IMPORT_EXAMPLE)?;
        let (receipt, manifest) = book.plan_bank_statement(&capability, name, code, request)??;
        let oid = hex(&manifest.document_oid().map_err(fa::BookError::from)?.0);
        ctx.out.at_book(&book)?;
        ctx.out.event("bank_draft_imported", vec![
            ("draft", s(format!("{:032x}", receipt.draft.0))),
            ("name", s(name)),
            ("instrument", s(code)),
            ("account", s(account_code)),
            ("owner", s(format!("{:032x}", capability.holder().0))),
            ("control_entry", s(format!("{:032x}", receipt.control_entry.0))),
            ("manifest_oid", s(&oid)),
            ("statement_oid", s(hex(&manifest.statement_oid.0))),
            ("line_count", Json::Int(manifest.line_oids.len() as i128)),
            ("line_oids", Json::Arr(manifest.line_oids.iter().map(|oid| s(hex(&oid.0))).collect())),
            ("recorded_at", Json::Int(i128::from(receipt.recorded_at.0))),
            ("already_recorded", Json::Bool(receipt.already_recorded)),
        ], &format!("{} CAMT.053 lines retained only in draft {name}. Review with bank match --draft {name} --instrument {code} --import draft:{oid} --grant privileged. No Docket import or cash posting.", manifest.line_oids.len()));
        return Ok(());
    }
    let recorded = if let Some(code) = instrument {
        book.import_bank_statement_for_instrument(&capability, code, request, csv_layout)
    } else if let Some(layout) = csv_layout {
        book.import_bank_statement_with_layout(&capability, request, layout)
    } else {
        book.import_bank_statement(&capability, request)
    }??;
    let manifest = &recorded.manifest;
    let unit = book
        .context()
        .units
        .get(manifest.unit)
        .ok_or_else(|| Fail::Internal("bank manifest unit is absent from the book".into()))?;
    let unit_code = unit.code.clone();
    let opening = money(manifest.opening_balance, manifest.unit, &book)?;
    let closing = money(manifest.closing_balance, manifest.unit, &book)?;
    let oid = hex(&recorded.manifest_oid.0);
    ctx.out.at_book(&book)?;
    ctx.out.event("bank_imported", vec![
        ("manifest_oid", s(&oid)),
        ("statement_oid", s(hex(&manifest.statement_oid.0))),
        ("statement_commit", s(hex(&manifest.statement_commit))),
        ("bank_format", s(manifest.format.name())),
        ("parser_revision", Json::Int(i128::from(manifest.format.parser_revision()))),
        ("layout_name", manifest.csv_layout.as_ref().map_or(Json::Null, |layout| s(&layout.name))),
        ("layout_digest", manifest.csv_layout.as_ref().map(|layout| {
            layout.digest().map(|digest| s(hex(&digest.0)))
                .map_err(|error| Fail::Internal(format!("bank CSV layout digest: {error}")))
        }).transpose()?.unwrap_or(Json::Null)),
        ("account", s(account_code)),
        ("account_ref", s(format!("{:032x}", manifest.account.0))),
        ("unit", s(unit_code)),
        ("sequence_number", Json::Int(i128::from(manifest.sequence_number))),
        ("statement_date", s(manifest.statement_date.render())),
        ("opening_balance", opening),
        ("closing_balance", closing),
        ("line_count", Json::Int(manifest.line_oids.len() as i128)),
        ("line_oids", Json::Arr(manifest.line_oids.iter().map(|oid| s(hex(&oid.0))).collect())),
        ("receipt_hash", s(hex(&recorded.receipt.receipt.receipt_hash))),
        ("recorded_at", Json::Int(i128::from(recorded.receipt.receipt.recorded_at.0))),
        ("already_recorded", Json::Bool(recorded.receipt.already_recorded)),
        ("continuity", s(if manifest.predecessor.is_some() { "verified_predecessor" } else { "unlinked" })),
        ("verified_predecessors", Json::Int(recorded.verified_predecessors as i128)),
        ("predecessor", predecessor_json(manifest, &book)?),
    ], &format!("{} bank statement #{} for {account_code}: {} lines; {} predecessor links verified (the oldest manifest remains explicitly unlinked); manifest {oid}; inspect proposals with fa bank match --import {oid} --grant privileged",
        if recorded.receipt.already_recorded { "already recorded" } else { "imported" },
        manifest.sequence_number, manifest.line_oids.len(), recorded.verified_predecessors));
    Ok(())
}

fn statement_limit() -> Result<u64, Fail> {
    fa_registry::evidence_policy::EvidencePolicy::embedded()
        .map(|policy| policy.max_document_bytes)
        .map_err(|error| Fail::Internal(format!("the embedded evidence policy: {error}")))
}

fn match_statement(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let draft = args.flag("--draft");
    let instrument = args.flag("--instrument");
    let example = if args.flag("--bank-format").is_some() {
        PREVIEW_EXAMPLE
    } else {
        MATCH_EXAMPLE
    };
    if instrument.is_some_and(|code| draft.is_none() || code.trim().is_empty()) {
        return Err(usage(
            "--instrument requires --draft and a nonempty BankAccount code",
            example,
        ));
    }
    if draft.is_some_and(|name| name.trim().is_empty()) {
        return Err(usage("bank match requires a nonempty draft name", example));
    }
    enum Input<'a> {
        Retained(Oid),
        UniqueDraft(&'a str),
        Sealed {
            name: &'a str,
            instrument: &'a str,
            oid: Oid,
        },
        Supplied {
            draft: &'a str,
            instrument: &'a str,
            format: BankFormat,
        },
    }
    let expected = expected_manifest(args)?;
    let previous_manifest = previous_manifest(args)?;
    let input = match (
        args.positional.as_slice(),
        args.flag("--bank-format"),
        args.flag("--import"),
    ) {
        ([_, _], None, None)
            if expected.is_none() && previous_manifest.is_none() && draft.is_some() =>
        {
            Input::UniqueDraft(required(args, "--draft", MATCH_EXAMPLE)?)
        }
        ([_, _], None, _) if expected.is_none() && previous_manifest.is_none() => {
            let source = required(args, "--import", MATCH_EXAMPLE)?;
            if let Some(oid) = source.strip_prefix("draft:") {
                if oid.len() != 64 {
                    return Err(usage(
                        "draft: requires a manifest digest",
                        DRAFT_READ_EXAMPLE,
                    ));
                }
                Input::Sealed {
                    name: required(args, "--draft", DRAFT_READ_EXAMPLE)?,
                    instrument: required(args, "--instrument", DRAFT_READ_EXAMPLE)?,
                    oid: Oid(crate::document::hex32(oid, "--import")?),
                }
            } else {
                Input::Retained(Oid(crate::document::hex32(source, "--import")?))
            }
        }
        ([_, _, path], Some(format), None) if path == "-" => {
            let selected = args
                .flag("--as-known-at")
                .or_else(|| args.flag("--known-at"));
            if selected.is_some() != expected.is_some() {
                return Err(usage(
                    "to repeat a supplied review, pass --as-known-at and --expect-manifest together",
                    PREVIEW_EXAMPLE,
                ));
            }
            Input::Supplied {
                draft: required(args, "--draft", PREVIEW_EXAMPLE)?,
                instrument: required(args, "--instrument", PREVIEW_EXAMPLE)?,
                format: BankFormat::parse_name(format)
                    .ok_or_else(|| usage("unsupported bank format", PREVIEW_EXAMPLE))?,
            }
        }
        _ => {
            return Err(usage(
                "bank match requires a sealed draft statement, a retained --import or a supplied draft preview. Only the supplied preview accepts --expect-manifest or --previous-import",
                PREVIEW_EXAMPLE,
            ));
        }
    };
    let layout_input = args.flag("--layout");
    if let Some(layout) = layout_input
        && (!matches!(
            input,
            Input::Supplied {
                format: BankFormat::Csv,
                ..
            }
        ) || !inline_layout(layout))
    {
        return Err(usage(
            "bank match accepts --layout only as inline JSON for a CSV preview",
            "fa bank match - --bank-format csv --layout '<JSON>' --draft <name> --instrument <bank-code>",
        ));
    }
    let date_window_days = args.flag("--date-window").map_or(Ok(3_u32), |value| {
        value
            .parse::<u32>()
            .ok()
            .filter(|days| i32::try_from(*days).is_ok())
            .ok_or_else(|| {
                usage(
                    "--date-window must be an integer from 0 to 2147483647 days",
                    example,
                )
            })
    })?;
    let capability = ctx.capability(args, &["read", "reconcile"])?;
    admit(&capability, false)?;
    if matches!(input, Input::Sealed { .. } | Input::UniqueDraft(_)) {
        fa_journal::draft::bank::admit_disclosure(&capability).map_err(fa::BookError::from)??;
    }
    // Admit current authority and resolve --as-known-at before response
    // metadata or time evidence.
    let mut known_at = None;
    let mut statement = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        book.read_scope(capability.holder(), &capability)??;
        let at = known_at_read_flag(args, book, out, &capability)?.0;
        if let Input::Supplied {
            instrument, format, ..
        } = input
        {
            // Resolve the requested prefix before reading stdin. In a bound
            // session the access receipt can advance HEAD before we match.
            let (selected, _) = book.bank_preview_target(&capability, instrument, at)??;
            statement = Some(BankPreviewRequest {
                previous_manifest,
                replay: expected.map(|manifest_oid| BankPreviewReplay {
                    known_at: selected,
                    manifest_oid,
                }),
                format,
                csv_layout: layout_input.map(layout::parse).transpose()?,
                bytes: crate::intake::read_document_with_limit(
                    &ctx.files,
                    "-",
                    statement_limit()?,
                )?,
                date_window_days,
            });
            return Ok(());
        }
        if let Some(seq) = at
            && let crate::cli::RecordedSeqCheck::BeyondHead(head) =
                crate::cli::check_recorded_seq_not_future(book, &capability, seq)?
        {
            let msg = match head {
                Some(head) => format!("known-at sequence {} is beyond book head {}", seq.0, head.0),
                None => format!("known-at sequence {} is beyond book head", seq.0),
            };
            return Err(Fail::Book(fa::BookError::Registers(
                fa_registers::RegisterError::InvalidSelection(msg),
            )));
        }
        known_at = Some(at);
        Ok(())
    })?;
    let known_at = known_at.flatten();
    if let Some(seq) = known_at {
        ctx.out.at_prefix(&book, seq);
    }
    let rehearsal;
    let native;
    let (report, review) = match input {
        Input::Supplied {
            draft, instrument, ..
        } => {
            let request = statement
                .ok_or_else(|| Fail::Internal("missing admitted statement input".into()))?;
            rehearsal = book.review_draft_bank_input(&capability, draft, instrument, request)??;
            (&rehearsal.rehearsed, Some(&rehearsal))
        }
        Input::UniqueDraft(name) => {
            rehearsal = book.review_unique_draft_statement(
                &capability,
                name,
                instrument,
                known_at,
                date_window_days,
            )??;
            (&rehearsal.rehearsed, Some(&rehearsal))
        }
        Input::Sealed {
            name,
            instrument,
            oid,
        } => {
            rehearsal = book.review_sealed_bank_statement(
                &capability,
                name,
                instrument,
                BankMatchRequest {
                    manifest_oid: oid,
                    known_at,
                    date_window_days,
                },
            )??;
            (&rehearsal.rehearsed, Some(&rehearsal))
        }
        Input::Retained(manifest_oid) => {
            let request = BankMatchRequest {
                manifest_oid,
                known_at,
                date_window_days,
            };
            if let Some(name) = draft {
                rehearsal =
                    book.review_draft_bank_matches(&capability, name, instrument, request)??;
                (&rehearsal.rehearsed, Some(&rehearsal))
            } else {
                native = book.match_bank_statement(&capability, request)??;
                (&native, None)
            }
        }
    };
    let source_at = review.map_or(report.known_at, |r| r.trunk.known_at);
    // One posted example per section keeps the envelope bounded even for
    // long statements. A rehearsal VID is never a trunk lookup target.
    let mut excluded: BTreeSet<_> = review
        .into_iter()
        .flat_map(|r| r.draft_entries.iter().map(|entry| entry.vid))
        .collect();
    let mut actions = Vec::new();
    let mut linked = BTreeSet::new();
    let mut link = |section: &'static str, index: usize, entry: &fa_model::EntryRef, leg: u16| {
        if !matches!(&book, crate::cli::BookRef::Replay { .. })
            && !linked.contains(section)
            && excluded.insert(entry.vid)
        {
            linked.insert(section);
            actions.push(crate::cli::entry_action(
                "entry",
                entry.vid,
                source_at,
                &format!("Inspect {section}[{index}] cash leg {leg} and its original evidence. This read confirms no match."),
            ));
        }
    };
    // Only native active claims can remove resources from eligibility. Greedy
    // proposals must not manufacture uniqueness for another statement line.
    let suggestions = report.suggestions()?;
    let mut suggested_count = 0_usize;
    // Lines that one entry fits in all but its date, and the window that takes
    // them all.
    let (mut late_count, mut late_window) = (0_usize, 0_u32);
    // A token fixes the operations and refuses `--grant`.
    let grant = if ctx.out.is_bound() {
        ""
    } else {
        " --grant privileged"
    };
    let records = match review {
        None => selection::Records::Trunk { grant },
        Some(review) if review.retained && review.source.body().owner == capability.holder() => {
            selection::Records::Draft {
                name: &review.source.body().name,
                planned: &review.draft_entries,
            }
        }
        Some(_) => selection::Records::Nowhere,
    };
    let occupied_bank_lines: BTreeSet<_> = report.occupied_bank_lines.iter().copied().collect();
    let confirmed_by_line: BTreeMap<_, _> = report
        .confirmed_matches
        .iter()
        .map(|recorded| (recorded.confirmation.line_ordinal, recorded))
        .collect();
    let native_eligibility;
    let eligibility = if let Some(review) = review {
        &review.comparison.eligibility
    } else {
        native_eligibility = report.pinned_eligibility()?;
        &native_eligibility
    };
    let ambiguous_count = eligibility
        .iter()
        .filter(|line| line.cash_legs > 1 || line.competing_lines)
        .count();
    let mut consumed = BTreeSet::new();
    let mut confirmed_count = 0_usize;
    let mut occupied_count = 0_usize;
    let mut unmatched_count = 0_usize;
    let mut rows = Vec::with_capacity(report.lines.len());
    let mut to_confirm = Vec::new();
    for (index, (line, proposal)) in report.lines.iter().zip(&report.proposals).enumerate() {
        let eligible = eligibility[index];
        let recorded = confirmed_by_line.get(&line.line_ordinal).copied();
        let occupied =
            occupied_bank_lines.contains(&(report.manifest.statement_oid, line.line_ordinal));
        let selected = if recorded.is_none() && !occupied {
            proposal.matched_entry_ordinal.and_then(|ordinal| {
                usize::try_from(ordinal)
                    .ok()
                    .and_then(|index| report.candidates.get(index))
            })
        } else {
            None
        };
        if let Some(candidate) = selected {
            consumed.insert(candidate.candidate.entry_ordinal);
        }
        let status = if recorded.is_some() {
            confirmed_count += 1;
            "confirmed"
        } else if occupied {
            occupied_count += 1;
            "occupied"
        } else if selected.is_some() {
            "proposed"
        } else {
            unmatched_count += 1;
            "unmatched"
        };
        // A selected match has its reason instead of a card and may hold many
        // legs; its row shows what the exact law says about the line today.
        let exact = recorded.and_then(|recorded| recorded.confirmation.exact());
        let decision_card = exact.map_or(&proposal.decision_card, |exact| &exact.decision_card);
        let card = decision_card
            .canonical_bytes()
            .map_err(|e| Fail::Internal(format!("bank decision card: {e}")))?;
        let proposal_digest = if let Some(recorded) = recorded {
            hex(&recorded.confirmation.proposal_digest)
        } else if let Some(review) = review {
            hex(&review.proposal_digest(index)?)
        } else {
            hex(&proposal.oid().map_err(|e| Fail::Internal(e.to_string()))?.0)
        };
        let proposal_principal = recorded.map_or(proposal.principal, |recorded| {
            recorded.confirmation.proposer
        });
        let proposer = format!("{:032x}", proposal_principal.0);
        let entry_ref = exact
            .map(|exact| exact.entry_ref)
            .or_else(|| selected.map(|candidate| candidate.candidate.entry_ref));
        let leg_ordinal = exact
            .map(|exact| exact.leg_ordinal)
            .or_else(|| selected.map(|candidate| candidate.leg_ordinal));
        let candidate_ordinal = exact
            .map(|exact| exact.candidate_ordinal)
            .or_else(|| selected.map(|candidate| candidate.candidate.entry_ordinal));
        if let (Some(entry), Some(leg)) = (&entry_ref, leg_ordinal) {
            link("proposals", rows.len(), entry, leg);
        }
        // Of a reversed entry the suggestions say how a person matches it.
        let confirmable = selected.is_some_and(|candidate| candidate.reversed_by.is_none());
        let direction = if line.side == Side::Credit {
            "inflow"
        } else {
            "outflow"
        };
        let confirmation_command = if review.is_none() && confirmable && eligible.is_unique() {
            let command = format!(
                "fa bank confirm --import {} --line-ordinal {} --proposal-digest {proposal_digest} --source-known-at {} --date-window {} --proposer {proposer}{grant}",
                hex(&report.manifest_oid.0),
                line.line_ordinal,
                report.known_at.0,
                report.date_window_days,
            );
            to_confirm.push(format!(
                "  line {}, {}, {direction} {}: {command}",
                line.line_ordinal,
                line.booking_date.render(),
                render_amount(line.amount.mantissa, line.amount.unit, &book)?,
            ));
            s(format!("{command} --json"))
        } else {
            Json::Null
        };
        let line_oid = hex(&report.manifest.line_oids[index].0);
        let source = if review.is_some_and(|r| r.draft_source.is_some()) {
            format!("draft:{line_oid}")
        } else if review.is_some_and(|r| r.supplied) {
            format!("preview:{line_oid}")
        } else {
            format!("D:{line_oid}")
        };
        let suggested = suggestions[index]
            .as_ref()
            .map(|found| {
                suggested_count += usize::from(selection::suggests(found));
                if let Some((_, days)) = report.wider_window(&found.exact_amount_near_misses) {
                    late_count += 1;
                    late_window = late_window.max(days);
                }
                let shown = selection::Suggested {
                    report,
                    line,
                    source: &source,
                    records,
                };
                shown.json(found, &book)
            })
            .transpose()?;
        rows.push(obj(vec![
            ("line_ordinal", Json::Int(i128::from(line.line_ordinal))),
            (
                "eligible_candidate_count",
                Json::Int(eligible.cash_legs as i128),
            ),
            ("competing_bank_lines", Json::Bool(eligible.competing_lines)),
            (
                "ambiguous",
                Json::Bool(eligible.cash_legs > 1 || eligible.competing_lines),
            ),
            ("line_document_oid", s(line_oid)),
            (
                "bank_line_id",
                s(hex(&line
                    .oid()
                    .map_err(|e| Fail::Internal(e.to_string()))?
                    .0)),
            ),
            ("booking_date", s(line.booking_date.render())),
            ("value_date", s(line.value_date.render())),
            ("direction", s(direction)),
            (
                "amount",
                money(line.amount.mantissa, line.amount.unit, &book)?,
            ),
            (
                "counterparty",
                untrusted_text_json(Some(line.counterparty.clone()), source.clone()),
            ),
            (
                "reference",
                untrusted_text_json(Some(line.reference.clone()), source),
            ),
            ("status", s(status)),
            (
                "entry_ref",
                entry_ref.map_or(Json::Null, |entry| {
                    obj(vec![
                        ("vid", s(format!("{:032x}", entry.vid.0))),
                        ("entry_digest", s(hex(&entry.entry_digest))),
                    ])
                }),
            ),
            (
                "leg_ordinal",
                leg_ordinal.map_or(Json::Null, |ordinal| Json::Int(i128::from(ordinal))),
            ),
            (
                "candidate_ordinal",
                candidate_ordinal.map_or(Json::Null, |ordinal| Json::Int(i128::from(ordinal))),
            ),
            ("decision_card", s(hex(&card))),
            (
                "decision_card_digest",
                s(hex(&decision_card
                    .digest()
                    .map_err(|e| Fail::Internal(e.to_string()))?)),
            ),
            ("proposal_digest", s(proposal_digest)),
            ("proposer", s(proposer)),
            ("confirmation_command", confirmation_command),
            (
                "confirmed_match",
                recorded
                    .map(|recorded| confirmation_fields(recorded, &book).map(obj))
                    .transpose()?
                    .unwrap_or(Json::Null),
            ),
            ("suggestions", suggested.unwrap_or(Json::Null)),
        ]));
    }
    let mut outstanding = Vec::new();
    for candidate in &report.candidates {
        // What matches of other lines left of the leg is still outstanding.
        let left = report.left_of(candidate);
        if consumed.contains(&candidate.candidate.entry_ordinal) || left == 0 {
            continue;
        }
        link(
            "outstanding",
            outstanding.len(),
            &candidate.candidate.entry_ref,
            candidate.leg_ordinal,
        );
        outstanding.push(obj(vec![
            (
                "entry_ref",
                obj(vec![
                    (
                        "vid",
                        s(format!("{:032x}", candidate.candidate.entry_ref.vid.0)),
                    ),
                    (
                        "entry_digest",
                        s(hex(&candidate.candidate.entry_ref.entry_digest)),
                    ),
                ]),
            ),
            ("leg_ordinal", Json::Int(i128::from(candidate.leg_ordinal))),
            (
                "effective_date",
                s(candidate.candidate.effective_date.render()),
            ),
            (
                "side",
                s(if candidate.candidate.side == Side::Debit {
                    "Debit"
                } else {
                    "Credit"
                }),
            ),
            (
                "amount",
                money(left, candidate.candidate.amount.unit, &book)?,
            ),
            (
                "leg_amount",
                money(
                    candidate.candidate.amount.mantissa,
                    candidate.candidate.amount.unit,
                    &book,
                )?,
            ),
            selection::reversed_by(candidate.reversed_by),
        ]));
    }
    let matched = consumed.len();
    let outstanding_count = outstanding.len();
    let unit_code = book
        .context()
        .units
        .get(report.manifest.unit)
        .ok_or_else(|| Fail::Internal("bank result unit is absent from the book".into()))?
        .code
        .clone();
    let mut fields = vec![
        ("manifest_oid", s(hex(&report.manifest_oid.0))),
        ("statement_oid", s(hex(&report.manifest.statement_oid.0))),
        ("account", s(&report.account_code)),
        (
            "account_ref",
            s(format!("{:032x}", report.manifest.account.0)),
        ),
        ("unit", s(unit_code)),
        ("known_at", Json::Int(i128::from(source_at.0))),
        ("statement_date", s(report.manifest.statement_date.render())),
        (
            "date_window",
            Json::Int(i128::from(report.date_window_days)),
        ),
        (
            "candidate_from",
            report
                .candidate_from
                .map_or(Json::Null, |day| s(day.render())),
        ),
        (
            "candidate_through",
            report
                .candidate_through
                .map_or(Json::Null, |day| s(day.render())),
        ),
        ("outstanding_scope", s(report.outstanding_scope)),
        (
            "outstanding_complete",
            Json::Bool(report.outstanding_complete),
        ),
        ("decision_epoch", s(hex(&report.decision_epoch))),
        ("method", s("exact_amount_date_reference")),
        ("confirmed", Json::Bool(false)),
        (
            "continuity",
            s(
                if review.is_some_and(|review| review.draft_source.is_some()) {
                    "draft_only"
                } else if review.is_some_and(|review| review.supplied) {
                    "unretained_preview"
                } else if report.manifest.predecessor.is_some() {
                    "verified_predecessor"
                } else {
                    "unlinked"
                },
            ),
        ),
        (
            "verified_predecessors",
            Json::Int(report.verified_predecessors as i128),
        ),
        ("predecessor", predecessor_json(&report.manifest, &book)?),
        ("line_count", Json::Int(report.lines.len() as i128)),
        ("proposed_count", Json::Int(matched as i128)),
        ("confirmed_count", Json::Int(confirmed_count as i128)),
        (
            "remaining_count",
            Json::Int((report.lines.len() - confirmed_count) as i128),
        ),
        ("occupied_count", Json::Int(occupied_count as i128)),
        ("ambiguous_count", Json::Int(ambiguous_count as i128)),
        ("unmatched_count", Json::Int(unmatched_count as i128)),
        ("outstanding_count", Json::Int(outstanding_count as i128)),
        (
            "statement_closing_balance",
            money(report.manifest.closing_balance, report.manifest.unit, &book)?,
        ),
        (
            "book_closing_balance",
            money(report.book_closing_balance, report.manifest.unit, &book)?,
        ),
        (
            "closing_difference",
            money(report.closing_difference, report.manifest.unit, &book)?,
        ),
        (
            "progress",
            progress_json(&report.progress, report.manifest.unit, &book)?,
        ),
        ("proposals", Json::Arr(rows)),
        ("outstanding", Json::Arr(outstanding)),
        (
            "open_proposals",
            Json::Arr(selection::open_proposals_json(report, &book)?),
        ),
    ];
    let (statement_close, close_words) = outstanding::close(report, &book)?;
    if review.is_none() {
        fields.push(("statement_close", statement_close));
    }
    let mut suggestion_count = 0;
    if let Some(review) = review {
        let body = review.source.body();
        let unit = report.manifest.unit;
        let mut suggestions = Vec::new();
        for advice in review.date_suggestions()? {
            link(
                "date_suggestions",
                suggestions.len(),
                &advice.entry_ref,
                advice.leg_ordinal,
            );
            let card = advice
                .decision_card
                .canonical_bytes()
                .map_err(|e| Fail::Internal(format!("bank suggestion card: {e}")))?;
            let digest = advice
                .decision_card
                .digest()
                .map_err(|e| Fail::Internal(format!("bank suggestion digest: {e}")))?;
            suggestions.push(obj(vec![
                ("line_ordinal", Json::Int(i128::from(advice.line_ordinal))),
                ("entry_ref", entry_ref_json(&advice.entry_ref)),
                ("leg_ordinal", Json::Int(i128::from(advice.leg_ordinal))),
                (
                    "candidate_ordinal",
                    Json::Int(i128::from(advice.candidate_ordinal)),
                ),
                (
                    "date_delta_days",
                    Json::Int(i128::from(advice.date_delta_days)),
                ),
                ("decision_card", s(hex(&card))),
                ("decision_card_digest", s(hex(&digest))),
                ("suggestion_digest", s(hex(&advice.suggestion_digest))),
            ]));
        }
        suggestion_count = suggestions.len();
        let ordinals = |lines: &[u32]| {
            Json::Arr(
                lines
                    .iter()
                    .map(|&line| Json::Int(i128::from(line)))
                    .collect(),
            )
        };
        fields.extend([
            ("draft", s(format!("{:032x}", body.vid().0))),
            ("name", s(&body.name)),
            ("owner", s(format!("{:032x}", body.owner.0))),
            ("source_digest", s(hex(&review.source_digest))),
            (
                "instrument",
                review
                    .instrument
                    .as_ref()
                    .map_or(Json::Null, |i| s(&i.code)),
            ),
            (
                "instrument_ref",
                review
                    .instrument
                    .as_ref()
                    .map_or(Json::Null, |i| s(format!("{:032x}", i.vid.0))),
            ),
            (
                "rehearsal_known_at",
                Json::Int(i128::from(report.known_at.0)),
            ),
            (
                "draft_entries",
                Json::Arr(review.draft_entries.iter().map(entry_ref_json).collect()),
            ),
            (
                "trunk_closing_balance",
                money(review.trunk.book_closing_balance, unit, &book)?,
            ),
            (
                "trunk_closing_difference",
                money(review.trunk.closing_difference, unit, &book)?,
            ),
            (
                "unchanged_exact_lines",
                ordinals(&review.comparison.unchanged_exact_lines),
            ),
            (
                "added_exact_lines",
                ordinals(&review.comparison.added_exact_lines),
            ),
            (
                "lost_exact_lines",
                ordinals(&review.comparison.lost_exact_lines),
            ),
            ("date_suggestions", Json::Arr(suggestions)),
            (
                "draft_source",
                review
                    .draft_source
                    .as_ref()
                    .map_or(Json::Null, draft_source_json),
            ),
        ]);
    }
    let max_inline = crate::verbs::registry()
        .map_err(|e| Fail::Internal(e.into()))?
        .daemon
        .max_frame_bytes
        .saturating_sub(128 * 1024);
    if obj(fields.clone()).render().len() > max_inline {
        return Err(usage(
            "the complete bank match response exceeds the inline transport bound; no statement lines, decision cards or unmatched book candidates within the search window were omitted",
            "narrow --date-window or request a smaller statement from the bank",
        ));
    }
    ctx.out.at_prefix(&book, source_at);
    ctx.out.effective(format!(
        "through:{}",
        report.manifest.statement_date.render()
    ));
    let candidate_window = match (report.candidate_from, report.candidate_through) {
        (Some(from), Some(through)) => {
            format!("{} through {} inclusive", from.render(), through.render())
        }
        _ => "none (the statement contains no bank lines)".into(),
    };
    if let Some(review) = review {
        let next = if let Some(record) = &review.draft_source {
            format!(
                "Draft statement control {:032x} recorded at {}. Native confirmation requires separate authorized intake with --expect-manifest {}.",
                record.entry_ref.vid.0,
                record.recorded_at.0,
                hex(&report.manifest_oid.0)
            )
        } else if review.draft_entries.is_empty() && !review.supplied {
            "Review unmatched lines, then repeat after planning any supported entries.".to_owned()
        } else if review.supplied {
            let link = report
                .manifest
                .predecessor
                .as_ref()
                .map_or_else(String::new, |prior| {
                    format!(" --previous-import {}", hex(&prior.manifest_oid.0))
                });
            format!(
                "Statement bytes were not retained. Use --expect-manifest {}{link} on a separate authorized bank import.",
                hex(&report.manifest_oid.0)
            )
        } else {
            "After authorized promotion run bank match again without --draft.".to_owned()
        };
        ctx.out.event_with_actions("bank_draft_matches_proposed", fields, &format!(
            "draft {} at {} for {} with {} planned entries. Closing difference changes from {} to {}. Unique exact proposals include {} unchanged and {} added. {} lost uniqueness. {matched} proposed, {ambiguous_count} ambiguous, {unmatched_count} unmatched, {confirmed_count} previously confirmed, {occupied_count} occupied. {suggestion_count} date suggestions for ambiguous lines. Review only. {next}",
            review.source.body().name, source_at.0, report.account_code, review.draft_entries.len(),
            render_amount(review.trunk.closing_difference, report.manifest.unit, &book)?,
            render_amount(report.closing_difference, report.manifest.unit, &book)?,
            review.comparison.unchanged_exact_lines.len(),
            review.comparison.added_exact_lines.len(),
            review.comparison.lost_exact_lines.len(),
        ), &actions);
        return Ok(());
    }
    let mut confirm = String::new();
    if matched > 0 {
        confirm.push_str("\nAn exact proposal claims nothing until a person confirms it.");
    }
    if !to_confirm.is_empty() {
        let token = if ctx.out.is_bound() {
            ", to run with the same token"
        } else {
            ""
        };
        confirm.push_str(&format!(
            " The command for each line that one entry fits{token}:\n{}",
            to_confirm.join("\n")
        ));
    }
    if to_confirm.len() < matched {
        confirm.push_str(&format!(
            "\nWithout a command: {}. There several entries or bank lines fit, or the entry was reversed.",
            matched - to_confirm.len()
        ));
    }
    if late_count > 0 {
        confirm.push_str(&format!(
            "\nOnly the date is in the way of {}: one entry fits otherwise, at most {late_window} days away. To look that far:\n  {}",
            selection::counted(late_count, "open line"),
            selection::look_again(report, late_window, grant),
        ));
    }
    ctx.out.event_with_actions("bank_matches_proposed", fields, &format!(
        "bank statement for {} at {}: {matched} exact proposals, {confirmed_count} active confirmations, {occupied_count} lines claimed under another retained interpretation, {ambiguous_count} ambiguous bank lines requiring review, {unmatched_count} unmatched bank lines, {outstanding_count} unmatched book candidates; {suggested_count} open lines have cash that might explain them, which a person selects with `fa bank propose`; {} recorded proposals wait for a second person; candidate search: {candidate_window}; {close_words}{confirm}",
        report.account_code, report.known_at.0, report.open_proposals.len(),
    ), &actions);
    Ok(())
}

/// The `bank_confirmation` shape. A selected match can hold many legs, so what
/// describes one leg is null there and `selection` lists them all.
fn confirmation_fields(
    recorded: &BankMatchRecorded,
    book: &fa::Book,
) -> Result<Vec<(&'static str, Json)>, Fail> {
    let confirmation = &recorded.confirmation;
    let exact = confirmation.exact();
    let lineage = exact.and_then(|exact| exact.lineage.as_ref());
    let selected = confirmation.selected();
    let previous_line_unmatch = match selected {
        Some(selected) => selected.previous_line_unmatch.as_ref(),
        None => lineage.and_then(|lineage| lineage.previous_line_unmatch.as_ref()),
    };
    Ok(vec![
        ("match_vid", s(format!("{:032x}", recorded.match_vid.0))),
        ("match_digest", s(hex(&recorded.match_digest))),
        ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
        ("manifest_oid", s(hex(&confirmation.manifest_oid.0))),
        ("statement_oid", s(hex(&confirmation.statement_oid.0))),
        (
            "line_ordinal",
            Json::Int(i128::from(confirmation.line_ordinal)),
        ),
        (
            "line_document_oid",
            s(hex(&confirmation.line_document_oid.0)),
        ),
        ("bank_line_oid", s(hex(&confirmation.bank_line_oid.0))),
        ("account_ref", s(format!("{:032x}", confirmation.account.0))),
        (
            "entry_ref",
            exact.map_or(Json::Null, |exact| entry_ref_json(&exact.entry_ref)),
        ),
        (
            "leg_ordinal",
            exact.map_or(Json::Null, |exact| Json::Int(i128::from(exact.leg_ordinal))),
        ),
        ("proposer", s(format!("{:032x}", confirmation.proposer.0))),
        (
            "confirmed_by",
            s(format!("{:032x}", confirmation.confirmed_by.0)),
        ),
        (
            "confirming_profile",
            s(confirmation.confirming_profile.name()),
        ),
        (
            "capability_commitment",
            s(hex(&confirmation.capability_commitment)),
        ),
        (
            "source_known_at",
            Json::Int(i128::from(confirmation.source_known_at.0)),
        ),
        (
            "date_window",
            exact.map_or(Json::Null, |exact| {
                Json::Int(i128::from(exact.date_window_days))
            }),
        ),
        ("proposal_digest", s(hex(&confirmation.proposal_digest))),
        (
            "line_generation",
            Json::Int(i128::from(confirmation.line_generation())),
        ),
        (
            "leg_generation",
            exact.map_or(Json::Null, |_| {
                Json::Int(i128::from(
                    lineage.map_or(0, |lineage| lineage.leg_generation),
                ))
            }),
        ),
        (
            "previous_line_unmatch",
            previous_line_unmatch.map_or(Json::Null, decision_ref_json),
        ),
        (
            "previous_leg_unmatch",
            lineage
                .and_then(|lineage| lineage.previous_leg_unmatch.as_ref())
                .map_or(Json::Null, decision_ref_json),
        ),
        (
            "method",
            s(if selected.is_some() {
                "person_selected"
            } else {
                "pinned_exact_one_to_one"
            }),
        ),
        (
            "selection",
            selected
                .map(|selected| selection::selection_json(selected, book))
                .transpose()?
                .unwrap_or(Json::Null),
        ),
    ])
}

fn confirm_statement(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "bank confirm takes its exact selection through flags",
            CONFIRM_EXAMPLE,
        ));
    }
    let manifest_oid = Oid(crate::document::hex32(
        required(args, "--import", CONFIRM_EXAMPLE)?,
        "--import",
    )?);
    let proposal_digest = crate::document::hex32(
        required(args, "--proposal-digest", CONFIRM_EXAMPLE)?,
        "--proposal-digest",
    )?;
    let line_ordinal = required(args, "--line-ordinal", CONFIRM_EXAMPLE)?
        .parse::<u32>()
        .map_err(|_| {
            usage(
                "--line-ordinal must be the proposal's unsigned line ordinal",
                CONFIRM_EXAMPLE,
            )
        })?;
    let source_known_at = required(args, "--source-known-at", CONFIRM_EXAMPLE)?
        .parse::<u64>()
        .map(fgdb_types::CommitSeq)
        .map_err(|_| usage("--source-known-at must be the proposal's numeric sequence, never HEAD or an instant", CONFIRM_EXAMPLE))?;
    let date_window_days = one_flag(args, "--date-window", CONFIRM_EXAMPLE)?
        .map_or(Ok(3_u32), |value| value.parse::<u32>())
        .map_err(|_| {
            usage(
                "--date-window must be the proposal's nonnegative integer day window",
                CONFIRM_EXAMPLE,
            )
        })?;
    let proposer = exact_vid(
        required(args, "--proposer", CONFIRM_EXAMPLE)?,
        "--proposer",
        "--proposer must be the exact 32-hex principal in the proposal",
        CONFIRM_EXAMPLE,
    )?;
    let capability = ctx.capability(args, &["read", "reconcile"])?;
    admit(&capability, false)?;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_human_writer(book, &capability, "bank_match_confirmer")
    })?;
    let recorded = book.confirm_bank_statement_match(
        &capability,
        BankConfirmationRequest {
            manifest_oid,
            line_ordinal,
            proposal_digest,
            source_known_at,
            date_window_days,
            proposer,
        },
    )??;
    let mut fields = confirmation_fields(&recorded, &book)?;
    fields.push(("already_recorded", Json::Bool(recorded.already_recorded)));
    let exact = recorded
        .confirmation
        .exact()
        .ok_or_else(|| Fail::Internal("an exact confirmation recorded a selection".into()))?;
    ctx.out.at_book(&book)?;
    ctx.out.event("bank_match_confirmed", fields, &format!(
        "{} bank line {} as match {:032x}; cash entry {:032x} leg {}, confirmed by {:032x} at {}; monetary entries are unchanged",
        if recorded.already_recorded { "already confirmed" } else { "confirmed" },
        recorded.confirmation.line_ordinal, recorded.match_vid.0,
        exact.entry_ref.vid.0, exact.leg_ordinal,
        recorded.confirmation.confirmed_by.0, recorded.recorded_at.0,
    ));
    Ok(())
}

fn confirmation_status(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "bank status selects one retained manifest through --import",
            STATUS_EXAMPLE,
        ));
    }
    let manifest_oid = Oid(crate::document::hex32(
        required(args, "--import", STATUS_EXAMPLE)?,
        "--import",
    )?);
    let capability = ctx.capability(args, &["read", "reconcile"])?;
    admit(&capability, false)?;
    let mut known_at = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        book.read_scope(capability.holder(), &capability)??;
        let at = known_at_read_flag(args, book, out, &capability)?.0;
        if let Some(seq) = at
            && let crate::cli::RecordedSeqCheck::BeyondHead(head) =
                crate::cli::check_recorded_seq_not_future(book, &capability, seq)?
        {
            let msg = match head {
                Some(head) => format!("known-at sequence {} is beyond book head {}", seq.0, head.0),
                None => format!("known-at sequence {} is beyond book head", seq.0),
            };
            return Err(Fail::Book(fa::BookError::Registers(
                fa_registers::RegisterError::InvalidSelection(msg),
            )));
        }
        known_at = Some(at);
        Ok(())
    })?;
    let known_at = known_at.flatten();
    if let Some(seq) = known_at {
        ctx.out.at_prefix(&book, seq);
    }
    let status = book.bank_confirmation_status(
        &capability,
        BankStatusRequest {
            manifest_oid,
            known_at,
        },
    )??;
    let reconciliation = book.bank_reconciliation_status(
        &capability,
        BankStatusRequest {
            manifest_oid,
            known_at: Some(status.known_at),
        },
    )??;
    let drifted = reconciliation
        .reconciliations
        .iter()
        .filter(|state| state.cash_drift || state.match_drift)
        .count();
    let line_count = status.manifest.line_oids.len();
    let confirmed = status
        .confirmations
        .iter()
        .map(|recorded| recorded.confirmation.line_ordinal)
        .collect::<BTreeSet<_>>()
        .len();
    let fields = vec![
        ("manifest_oid", s(hex(&status.manifest_oid.0))),
        ("statement_oid", s(hex(&status.manifest.statement_oid.0))),
        (
            "account_ref",
            s(format!("{:032x}", status.manifest.account.0)),
        ),
        ("known_at", Json::Int(i128::from(status.known_at.0))),
        ("line_count", Json::Int(line_count as i128)),
        ("confirmed_lines", Json::Int(confirmed as i128)),
        (
            "remaining_lines",
            Json::Int((line_count - confirmed) as i128),
        ),
        ("scope", s("recorded_confirmations")),
        (
            "reconciled_through",
            reconciliation
                .reconciled_through
                .map_or(Json::Null, |day| s(day.render())),
        ),
        ("drifted_reconciliations", Json::Int(drifted as i128)),
        (
            "reconciliations",
            Json::Arr(
                reconciliation
                    .reconciliations
                    .iter()
                    .map(|state| reconciliation_state_json(state, &book))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        ),
        (
            "confirmations",
            Json::Arr(
                status
                    .confirmations
                    .iter()
                    .map(|recorded| confirmation_fields(recorded, &book).map(obj))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        ),
    ];
    let max_inline = crate::verbs::registry()
        .map_err(|error| Fail::Internal(error.into()))?
        .daemon
        .max_frame_bytes
        .saturating_sub(128 * 1024);
    if obj(fields.clone()).render().len() > max_inline {
        return Err(usage(
            "the complete recorded confirmation inventory exceeds the inline transport bound; no lines were omitted",
            "select a smaller retained statement",
        ));
    }
    ctx.out.at_prefix(&book, status.known_at);
    ctx.out.event("bank_confirmation_status", fields, &format!(
        "{confirmed} of {line_count} bank lines have recorded confirmations at {}; {} have never been confirmed; {} immutable statement closes, {drifted} with cash or match drift; reconciliation cutoff {}",
        status.known_at.0, line_count - confirmed, reconciliation.reconciliations.len(),
        reconciliation.reconciled_through.map_or_else(|| "not established".into(), |day| day.render()),
    ));
    Ok(())
}

fn decision_ref_json(reference: &BankDecisionRef) -> Json {
    obj(vec![
        ("vid", s(format!("{:032x}", reference.vid.0))),
        ("digest", s(hex(&reference.digest))),
    ])
}

/// A statement sealed into a draft, as the `bank_draft_source` shape.
pub(crate) fn draft_source_json(source: &fa_journal::DraftSourceRecord) -> Json {
    obj(vec![
        ("entry_ref", entry_ref_json(&source.entry_ref)),
        ("recorded_at", Json::Int(i128::from(source.recorded_at.0))),
    ])
}

fn entry_ref_json(reference: &fa_model::EntryRef) -> Json {
    obj(vec![
        ("vid", s(format!("{:032x}", reference.vid.0))),
        ("entry_digest", s(hex(&reference.entry_digest))),
    ])
}

fn reconciliation_record_json(
    recorded: &BankReconciliationRecorded,
    book: &fa::Book,
) -> Result<Json, Fail> {
    let claim = &recorded.claim;
    let manifest = &claim.manifest;
    let mut fields = vec![
        (
            "attestation_vid",
            s(format!("{:032x}", recorded.attestation_vid.0)),
        ),
        ("attestation_digest", s(hex(&recorded.attestation_digest))),
        ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
        ("already_recorded", Json::Bool(recorded.already_recorded)),
        ("principal", s(format!("{:032x}", recorded.principal.0))),
        ("manifest_oid", s(hex(&claim.manifest_oid.0))),
        ("statement_oid", s(hex(&manifest.statement_oid.0))),
        ("account_ref", s(format!("{:032x}", manifest.account.0))),
        ("unit_id", Json::Int(i128::from(manifest.unit.0))),
        ("statement_date", s(manifest.statement_date.render())),
        (
            "evaluated_known_at",
            Json::Int(i128::from(claim.evaluated_known_at.0)),
        ),
        (
            "cash_balance",
            money(claim.cash_balance, manifest.unit, book)?,
        ),
        ("cash_fold_digest", s(hex(&claim.cash_fold_digest))),
        (
            "matches",
            Json::Arr(claim.matches.iter().map(decision_ref_json).collect()),
        ),
        (
            "selected_matches",
            Json::Int(i128::from(claim.selected.selected)),
        ),
        (
            "self_confirmed_matches",
            Json::Int(i128::from(claim.selected.self_confirmed)),
        ),
        (
            "scope",
            s(if claim.outstanding.is_empty() {
                "exact_statement_close"
            } else {
                "outstanding_adjusted_statement_close"
            }),
        ),
    ];
    fields.extend(outstanding::fields(recorded, book)?);
    Ok(obj(fields))
}

fn reconciliation_state_json(
    state: &BankReconciliationState,
    book: &fa::Book,
) -> Result<Json, Fail> {
    Ok(obj(vec![
        (
            "reconciliation",
            reconciliation_record_json(&state.recorded, book)?,
        ),
        ("historical_claim_verified", Json::Bool(true)),
        (
            "cash_balance",
            money(state.cash_balance, state.recorded.claim.manifest.unit, book)?,
        ),
        ("cash_fold_digest", s(hex(&state.cash_fold_digest))),
        (
            "active_matches",
            Json::Arr(state.active_matches.iter().map(decision_ref_json).collect()),
        ),
        ("balance_drift", Json::Bool(state.balance_drift)),
        ("cash_drift", Json::Bool(state.cash_drift)),
        ("match_drift", Json::Bool(state.match_drift)),
        (
            "changed_entries",
            Json::Arr(state.changed_entries.iter().map(entry_ref_json).collect()),
        ),
        (
            "citing_entries",
            Json::Arr(state.citing_entries.iter().map(entry_ref_json).collect()),
        ),
    ]))
}

fn reconcile_statement(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "bank reconcile selects one reviewed statement through flags",
            RECONCILE_EXAMPLE,
        ));
    }
    let outstanding = outstanding::parse(args)?;
    let manifest_oid = Oid(crate::document::hex32(
        required(args, "--import", RECONCILE_EXAMPLE)?,
        "--import",
    )?);
    let evaluated_known_at = required(args, "--source-known-at", RECONCILE_EXAMPLE)?
        .parse::<u64>()
        .map(fgdb_types::CommitSeq)
        .map_err(|_| {
            usage(
                "--source-known-at must be the reviewed numeric sequence, never HEAD or an instant",
                RECONCILE_EXAMPLE,
            )
        })?;
    let routed = ctx.routed_through_daemon();
    let capability = ctx.capability(args, &["read", "reconcile"])?;
    admit(&capability, false)?;
    let mut key = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_human_writer(book, &capability, "bank_statement_reconciler")?;
        key = crate::principal::load_principal_key_from_files(
            &ctx.files,
            routed,
            args,
            "--sign-key",
        )?;
        Ok(())
    })?;
    crate::principal::sign_with(&mut book, key);
    let recorded = book.reconcile_bank_statement_with_outstanding(
        &capability,
        BankReconciliationRequest {
            manifest_oid,
            evaluated_known_at,
        },
        outstanding,
    )??;
    let fields = vec![(
        "reconciliation",
        reconciliation_record_json(&recorded, &book)?,
    )];
    ctx.out.at_book(&book)?;
    let selected = recorded.claim.selected;
    ctx.out.event("bank_reconciled", fields, &format!(
        "{} statement close {:032x} through {} at reviewed prefix {}, with {} matches, of which a person selected {} ({} confirmed by the same person), and {} declared outstanding cash legs; backdated cash postings require reconcile authority and retain this attestation",
        if recorded.already_recorded { "already recorded" } else { "recorded" },
        recorded.attestation_vid.0, recorded.claim.manifest.statement_date.render(),
        recorded.claim.evaluated_known_at.0,
        recorded.claim.matches.len(), selected.selected, selected.self_confirmed,
        recorded.claim.outstanding.len(),
    ));
    Ok(())
}

fn reconciliation_status(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "bank reconciliation selects retained close metadata through flags",
            RECONCILIATION_EXAMPLE,
        ));
    }
    let manifest_oid = Oid(crate::document::hex32(
        required(args, "--import", RECONCILIATION_EXAMPLE)?,
        "--import",
    )?);
    let known_at = metadata_prefix(args, RECONCILIATION_EXAMPLE)?;
    let capability = ctx.capability(args, &["read", "reconcile"])?;
    let mut admitted_at = None;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        admitted_at = Some(book.admit_bank_match_history(&capability, known_at)??);
        Ok(())
    })?;
    let at = admitted_at
        .ok_or_else(|| Fail::Internal("admitted bank reconciliation prefix is absent".into()))?;
    ctx.out.at_prefix(&book, at);
    let status = book.bank_reconciliation_status(
        &capability,
        BankStatusRequest {
            manifest_oid,
            known_at,
        },
    )??;
    let drifted = status
        .reconciliations
        .iter()
        .filter(|state| state.cash_drift || state.match_drift)
        .count();
    let fields = vec![
        ("manifest_oid", s(hex(&status.manifest_oid.0))),
        ("known_at", Json::Int(i128::from(status.known_at.0))),
        (
            "reconciled_through",
            status
                .reconciled_through
                .map_or(Json::Null, |day| s(day.render())),
        ),
        (
            "reconciliation_count",
            Json::Int(status.reconciliations.len() as i128),
        ),
        ("drifted_count", Json::Int(drifted as i128)),
        (
            "reconciliations",
            Json::Arr(
                status
                    .reconciliations
                    .iter()
                    .map(|state| reconciliation_state_json(state, &book))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        ),
    ];
    let max_inline = crate::verbs::registry()
        .map_err(|error| Fail::Internal(error.into()))?
        .daemon
        .max_frame_bytes
        .saturating_sub(128 * 1024);
    if obj(fields.clone()).render().len() > max_inline {
        return Err(usage(
            "the complete statement-close history exceeds the inline transport bound; no closes or drift citations were omitted",
            "select an earlier retained prefix or inspect a smaller statement history",
        ));
    }
    ctx.out.known_at(status.known_at);
    ctx.out.event("bank_reconciliation_status", fields, &format!(
        "{} verified historical statement closes at {}; {drifted} have later cash or match drift; reconciliation cutoff {}",
        status.reconciliations.len(), status.known_at.0,
        status.reconciled_through.map_or_else(|| "not established".into(), |day| day.render()),
    ));
    Ok(())
}

fn unmatch_fields(recorded: &BankUnmatchRecorded) -> Vec<(&'static str, Json)> {
    let unmatch = &recorded.unmatch;
    vec![
        ("unmatch_vid", s(format!("{:032x}", recorded.unmatch_vid.0))),
        ("unmatch_digest", s(hex(&recorded.unmatch_digest))),
        ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
        ("target", decision_ref_json(&unmatch.target)),
        // Null for a release from before reasons were kept.
        (
            "reason",
            untrusted_text_json(
                unmatch.reason.clone(),
                format!("E:{:032x}", recorded.unmatch_vid.0),
            ),
        ),
        (
            "unmatched_by",
            s(format!("{:032x}", unmatch.unmatched_by.0)),
        ),
        ("unmatching_profile", s(unmatch.unmatching_profile.name())),
        (
            "capability_commitment",
            s(hex(&unmatch.capability_commitment)),
        ),
        (
            "security_policy_epoch",
            Json::Int(i128::from(unmatch.security_policy_epoch)),
        ),
        ("already_recorded", Json::Bool(recorded.already_recorded)),
    ]
}

fn unmatch_statement(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "bank unmatch selects one exact confirmation through --match and --digest",
            UNMATCH_EXAMPLE,
        ));
    }
    let target = BankDecisionRef {
        vid: exact_vid(
            required(args, "--match", UNMATCH_EXAMPLE)?,
            "--match",
            "--match must be the confirmation's 32-hex VID",
            UNMATCH_EXAMPLE,
        )?,
        digest: crate::document::hex32(required(args, "--digest", UNMATCH_EXAMPLE)?, "--digest")?,
    };
    let reason = required(args, "--reason", UNMATCH_EXAMPLE)?.to_string();
    let capability = ctx.capability(args, &["read", "reconcile"])?;
    admit(&capability, false)?;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_human_writer(book, &capability, "bank_match_corrector")
    })?;
    let recorded =
        book.unmatch_bank_match(&capability, BankUnmatchRequest { target, reason })??;
    ctx.out.at_book(&book)?;
    ctx.out.event("bank_match_unmatched", unmatch_fields(&recorded), &format!(
        "{} release {:032x} for bank match {:032x}; released by {:032x} at {}; the original decision remains in history",
        if recorded.already_recorded { "already recorded" } else { "recorded" },
        recorded.unmatch_vid.0, recorded.unmatch.target.vid.0,
        recorded.unmatch.unmatched_by.0, recorded.recorded_at.0,
    ));
    Ok(())
}

fn match_history(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "bank history selects native decisions through optional --account and --import filters",
            HISTORY_EXAMPLE,
        ));
    }
    let account_code = one_flag(args, "--account", HISTORY_EXAMPLE)?;
    if account_code == Some("") {
        return Err(usage(
            "--account must name a cash account code",
            HISTORY_EXAMPLE,
        ));
    }
    let manifest_oid = one_flag(args, "--import", HISTORY_EXAMPLE)?
        .map(|value| crate::document::hex32(value, "--import").map(Oid))
        .transpose()?;
    let known_at = metadata_prefix(args, HISTORY_EXAMPLE)?;
    let capability = ctx.capability(args, &["read", "reconcile"])?;
    let mut admitted_at = None;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        // Native admission checks current revocation and the selected reach
        // before history hydration or response metadata is available.
        admitted_at = Some(book.admit_bank_match_history(&capability, known_at)??);
        Ok(())
    })?;
    let at = admitted_at
        .ok_or_else(|| Fail::Internal("admitted bank history prefix is absent".into()))?;
    ctx.out.at_prefix(&book, at);
    let history = book.bank_match_history(&capability, known_at, None)??;
    let account = account_code.map(|code| account_vid(book.context().book_id, code));
    let in_scope = |recorded: &BankMatchRecorded| {
        account.is_none_or(|account| recorded.confirmation.account == account)
            && manifest_oid.is_none_or(|manifest| recorded.confirmation.manifest_oid == manifest)
    };
    let confirmations: Vec<_> = history
        .confirmations
        .iter()
        .filter(|recorded| in_scope(recorded))
        .collect();
    let targets: BTreeSet<_> = confirmations
        .iter()
        .map(|recorded| (recorded.match_vid, recorded.match_digest))
        .collect();
    let unmatches: Vec<_> = history
        .unmatches
        .iter()
        .filter(|recorded| {
            targets.contains(&(recorded.unmatch.target.vid, recorded.unmatch.target.digest))
        })
        .collect();
    let active: Vec<_> = history
        .active
        .iter()
        .filter(|recorded| in_scope(recorded))
        .collect();
    let confirmation_count = confirmations.len();
    let unmatch_count = unmatches.len();
    let active_count = active.len();
    let fields = vec![
        ("known_at", Json::Int(i128::from(history.known_at.0))),
        ("scope", s("match_history")),
        ("account", account_code.map_or(Json::Null, s)),
        (
            "account_ref",
            account.map_or(Json::Null, |account| s(format!("{:032x}", account.0))),
        ),
        (
            "manifest_oid",
            manifest_oid.map_or(Json::Null, |manifest| s(hex(&manifest.0))),
        ),
        ("confirmation_count", Json::Int(confirmation_count as i128)),
        ("unmatch_count", Json::Int(unmatch_count as i128)),
        ("active_count", Json::Int(active_count as i128)),
        (
            "confirmations",
            Json::Arr(
                confirmations
                    .into_iter()
                    .map(|recorded| confirmation_fields(recorded, &book).map(obj))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        ),
        (
            "unmatches",
            Json::Arr(
                unmatches
                    .into_iter()
                    .map(|recorded| obj(unmatch_fields(recorded)))
                    .collect(),
            ),
        ),
        (
            "active",
            Json::Arr(
                active
                    .into_iter()
                    .map(|recorded| confirmation_fields(recorded, &book).map(obj))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        ),
    ];
    let max_inline = crate::verbs::registry()
        .map_err(|error| Fail::Internal(error.into()))?
        .daemon
        .max_frame_bytes
        .saturating_sub(128 * 1024);
    if obj(fields.clone()).render().len() > max_inline {
        return Err(usage(
            "the complete bank decision history exceeds the inline transport bound; no decisions were omitted",
            "select --account, --import or an earlier numeric --as-known-at prefix",
        ));
    }
    ctx.out.known_at(history.known_at);
    ctx.out.event("bank_match_history", fields, &format!(
        "bank decision history at {}: {confirmation_count} confirmations, {unmatch_count} releases, {active_count} active matches",
        history.known_at.0,
    ));
    Ok(())
}
