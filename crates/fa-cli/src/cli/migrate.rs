//! `fa migrate` (plan §8.6, Appendix A MigrationRun, bead fa-wk4h).

use fa::{Book, BookError};
use fa_journal::{PostRequest, Refusal, exit};
use fa_model::{ControlPayload, EntryClass, EntryOrigin, EntryPayload, Id128, Oid};
use fa_money::Amount;
use fa_policy::Capability;
use fa_time::DateDay;
use fgdb_types::VId;

use crate::document;

use super::{
    Args, Ctx, Fail, Json, MAX_PLAN_BYTES, Out, build_proposal_from_intent, emit_posted, hex,
    known_at_flag, obj, parse_json, parse_vid, read_plan_bytes, registered_unit_spelling,
    reject_future_whole_book_prefix, render_amount, req_str, resolve_unit_on, s, unhandled,
    units_at_known_at, usage, write_post_plan,
};

const MIGRATE_PLAN_DOMAIN: &[u8; 16] = b"FA-MIGRATE-PLAN\0";
const MIGRATE_PLAN_VERSION: u16 = 1;

fn resolve_migration_run_vid(book_id: Id128, text: &str) -> VId {
    let trimmed = text.strip_prefix("MR:").unwrap_or(text);
    if trimmed.len() == 32
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(v) = u128::from_str_radix(trimmed, 16)
    {
        return VId(v);
    }
    fa_model::migration_run_vid(book_id, trimmed)
}

fn encode_migrate_plan(action_tag: u8, run: VId, proposal: &EntryPayload) -> Result<Vec<u8>, Fail> {
    let payload_bytes = proposal
        .clone()
        .seal(Vec::new(), None)
        .and_then(|entry| entry.encode())
        .map_err(|e| Fail::Internal(format!("encode migration proposal: {e}")))?;
    let mut w = fa_model::Writer::new();
    w.fixed(MIGRATE_PLAN_DOMAIN)
        .u16(MIGRATE_PLAN_VERSION)
        .u8(action_tag)
        .u128(run.0)
        .bytes(&payload_bytes);
    w.finish()
        .map_err(|e| Fail::Internal(format!("encode migration plan: {e}")))
}

fn decode_migrate_plan(
    bytes: &[u8],
    expected_tag: u8,
    action_name: &str,
) -> Result<(VId, EntryPayload), Fail> {
    let mut r = fa_model::Reader::new(bytes);
    let (tag, run, payload_bytes) = (|| -> Result<(u8, VId, Vec<u8>), fa_model::DecodeError> {
        let domain: [u8; 16] = r.fixed("migrate_plan.domain")?;
        if domain != *MIGRATE_PLAN_DOMAIN {
            return Err(r.invalid("migrate_plan.domain"));
        }
        if r.u16("migrate_plan.version")? != MIGRATE_PLAN_VERSION {
            return Err(r.invalid("migrate_plan.version"));
        }
        let tag = r.u8("migrate_plan.action")?;
        let run = VId(r.u128("migrate_plan.run")?);
        let payload = r.bytes(MAX_PLAN_BYTES, "migrate_plan.proposal")?.to_vec();
        r.finish()?;
        Ok((tag, run, payload))
    })()
    .map_err(|e| {
        usage(
            format!("invalid migration plan: {e}"),
            format!("plan first with `fa migrate {action_name} ... --dry-run`"),
        )
    })?;
    if tag != expected_tag {
        return Err(usage(
            format!("plan file was prepared for a different migration action (tag {tag})"),
            format!("pass a plan prepared with `fa migrate {action_name} --dry-run`"),
        ));
    }
    let proposal = fa_model::Entry::decode(&payload_bytes)
        .map(|entry| entry.proposal)
        .map_err(|e| {
            usage(
                format!("invalid migration proposal in plan: {e}"),
                format!("plan first with `fa migrate {action_name} ... --dry-run`"),
            )
        })?;
    Ok((run, proposal))
}

fn parse_tb_amount_str(
    raw: &str,
    unit_spelling: &str,
    book: &Book,
    effective_date: DateDay,
    what: &str,
) -> Result<Amount, Fail> {
    let trimmed = raw.trim();
    let candidate = if trimmed.contains(' ') {
        trimmed.to_string()
    } else {
        format!("{trimmed} {unit_spelling}")
    };
    fa_journal::parse_amount_on(
        &book.context().units,
        book.unit_cutovers(),
        &candidate,
        effective_date,
    )
    .map_err(|e| {
        usage(
            format!("{what}: invalid amount `{raw}`: {e}"),
            "\"10.00\" or \"10.00 USD\"",
        )
    })
}

fn parse_migration_tb_lines(
    book: &Book,
    value: Option<&Json>,
    effective_date: DateDay,
    what: &str,
) -> Result<Vec<fa_journal::TrialBalanceLine>, Fail> {
    let Some(Json::Arr(items)) = value else {
        return Err(usage(
            format!("{what} must be a JSON array of trial balance lines"),
            "lines: [{\"account\": \"1000\", \"unit\": \"USD\", \"debit\": \"10.00\"}]",
        ));
    };
    let ctx = book.context();
    let base_code = ctx
        .units
        .get(book.base_unit())
        .map(|u| u.code.as_str())
        .unwrap_or("USD");
    let default_unit =
        resolve_unit_on(book, base_code, effective_date).unwrap_or_else(|| book.base_unit());
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let at = format!("{what}[{idx}]");
        only_fields(
            item,
            &[
                "account",
                "account_code",
                "unit",
                "debit",
                "credit",
                "net",
                "mantissa",
            ],
            &at,
            "a trial balance line has an account, a unit and one amount; dimensions, parties and memos belong on the legs that `fa migrate stage` posts",
        )?;
        let Some((_, Json::Str(account))) = one_of(item, &["account", "account_code"], &at)? else {
            return Err(usage(
                format!("{at}: `account` (or `account_code`) must be a string"),
                "{\"account\": \"1000\", \"debit\": \"10.00\"}",
            ));
        };
        let stated = match text_field(item, "unit", &at)? {
            None => None,
            Some(code) => Some(resolve_unit_on(book, code, effective_date).ok_or_else(|| {
                usage(
                    format!("{at}: unknown unit `{code}`"),
                    "use a registered unit code such as USD",
                )
            })?),
        };
        let unit = stated.unwrap_or(default_unit);
        let (line_unit, mantissa) = match one_of(
            item,
            &["debit", "credit", "net", "mantissa"],
            &at,
        )? {
            Some(("mantissa", Json::Int(mantissa))) => (unit, *mantissa),
            Some(("mantissa", _)) => {
                return Err(usage(
                    format!("{at}: `mantissa` must be an integer"),
                    "{\"account\": \"1000\", \"unit\": \"USD\", \"mantissa\": 1000}",
                ));
            }
            Some((side, Json::Str(text))) => {
                let spelling = registered_unit_spelling(unit, &ctx.units)?;
                let at = format!("{at}.{side}");
                let amount = parse_tb_amount_str(text, &spelling, book, effective_date, &at)?;
                if stated.is_some_and(|stated| stated != amount.unit) {
                    return Err(usage(
                        format!("{at}: `{text}` is not in the line's `unit`, {spelling}"),
                        "name the unit once, or the same unit twice",
                    ));
                }
                let mantissa = if side == "credit" {
                    amount.mantissa.checked_neg().ok_or_else(|| {
                        usage(format!("{at}: amount overflows"), "\"credit\": \"10.00\"")
                    })?
                } else {
                    amount.mantissa
                };
                (amount.unit, mantissa)
            }
            Some((side, _)) => {
                return Err(usage(
                    format!("{at}: `{side}` must be a string"),
                    "{\"account\": \"1000\", \"debit\": \"10.00\"}",
                ));
            }
            None => {
                return Err(usage(
                    format!(
                        "{at}: supply `debit`, `credit`, `net`, or `mantissa` on each trial balance line"
                    ),
                    "{\"account\": \"1000\", \"debit\": \"10.00\"}",
                ));
            }
        };
        out.push((
            idx,
            fa_journal::TrialBalanceLine {
                account_code: account.clone(),
                unit: line_unit,
                mantissa,
            },
        ));
    }
    // The body stores its lines by account code, then by the unit's place in
    // the book's registry, which the person writing the run never sees: the
    // order they give carries no meaning, so the lines take the stored order
    // here (fa-4kch). The sort is stable, so a repeated line is named after
    // the line it repeats, by the positions the person gave.
    out.sort_by(|(_, a), (_, b)| {
        (a.account_code.as_str(), a.unit).cmp(&(b.account_code.as_str(), b.unit))
    });
    if let Some(pair) = out
        .windows(2)
        .find(|w| (&w[0].1.account_code, w[0].1.unit) == (&w[1].1.account_code, w[1].1.unit))
    {
        let ((first, line), (second, _)) = (&pair[0], &pair[1]);
        let unit = registered_unit_spelling(line.unit, &ctx.units)?;
        let account = &line.account_code;
        return Err(usage(
            format!(
                "{what}[{second}] repeats {what}[{first}]: both declare `{account}` in {unit}, and a trial balance has one line for each account and unit"
            ),
            format!(
                "declare `{account}` in {unit} once, at the balance the legacy trial balance states"
            ),
        ));
    }
    Ok(out.into_iter().map(|(_, line)| line).collect())
}

/// A run file is the declaration the finished migration is tied out against,
/// so a field nobody reads is refused and never dropped.
fn only_fields(item: &Json, known: &[&str], at: &str, about: &str) -> Result<(), Fail> {
    let Json::Obj(fields) = item else {
        return Err(usage(format!("{at} must be a JSON object"), about));
    };
    match fields
        .iter()
        .find(|(field, _)| !known.contains(&field.as_str()))
    {
        Some((field, _)) => Err(usage(
            format!("{at}: unknown field `{field}`"),
            format!("fields: {}; {about}", known.join(", ")),
        )),
        None => Ok(()),
    }
}

/// The one field of `names` that is given. Two could contradict each other,
/// and a trial balance that loses one of them ties out to the wrong totals.
fn one_of<'a>(
    item: &'a Json,
    names: &[&'static str],
    at: &str,
) -> Result<Option<(&'static str, &'a Json)>, Fail> {
    let mut given = names.iter().filter_map(|name| {
        let value = item.get(name).filter(|value| **value != Json::Null)?;
        Some((*name, value))
    });
    let first = given.next();
    match (first, given.next()) {
        (Some((one, _)), Some((other, _))) => Err(usage(
            format!("{at}: give `{one}` or `{other}`, not both"),
            "of an amount, `net` is debits less credits",
        )),
        _ => Ok(first),
    }
}

/// An optional text field. Another type is refused, not read as absent.
fn text_field<'a>(item: &'a Json, name: &str, at: &str) -> Result<Option<&'a str>, Fail> {
    match item.get(name) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Str(text)) => Ok(Some(text)),
        Some(_) => Err(usage(
            format!("{at}: `{name}` must be a string"),
            format!("\"{name}\": \"...\""),
        )),
    }
}

fn parse_migration_run_body(
    book: &Book,
    args: &Args,
    doc: &Json,
) -> Result<fa_journal::RunBody, Fail> {
    const RUN: &str = "migration run";
    only_fields(
        doc,
        &[
            "run_key",
            "source_system",
            "mode",
            "trial_balance",
            "opening_date",
            "sole_opening_source",
            "lines",
            "periods",
            "detail_base",
            "idempotency_key",
            "description",
        ],
        RUN,
        "the entries themselves come with `fa migrate stage`",
    )?;
    for name in ["idempotency_key", "description"] {
        text_field(doc, name, RUN)?;
    }
    let run_key = text_field(doc, "run_key", RUN)?
        .or_else(|| args.flag("--run"))
        .or_else(|| args.flag("--key"))
        .ok_or_else(|| {
            usage(
                "migration run requires `run_key` in the intent or `--run <key>`",
                "\"run_key\": \"go-live-2026\"",
            )
        })?
        .to_string();
    let source_system = text_field(doc, "source_system", RUN)?
        .unwrap_or("legacy")
        .to_string();
    let mode = match text_field(doc, "mode", RUN)?.unwrap_or("OpeningOnly") {
        "OpeningOnly" | "opening_only" | "opening-only" => fa_journal::RunMode::OpeningOnly,
        "PeriodBalances" | "period_balances" | "period-balances" => {
            fa_journal::RunMode::PeriodBalances
        }
        "FullDetail" | "full_detail" | "full-detail" => fa_journal::RunMode::FullDetail,
        other => {
            return Err(usage(
                format!("unknown migration mode `{other}`"),
                "mode: OpeningOnly | PeriodBalances | FullDetail",
            ));
        }
    };
    let tb_str = text_field(doc, "trial_balance", RUN)?
        .or_else(|| args.flag("--evidence"))
        .ok_or_else(|| {
            usage(
                "migration run requires `trial_balance` document oid in the intent or `--evidence <oid>`",
                "\"trial_balance\": \"<64-hex-oid>\"",
            )
        })?;
    let trial_balance = Oid(document::hex32(tb_str, "trial_balance")?);
    let opening_date_str = req_str(doc, "opening_date", "migration run")?;
    let opening_date = DateDay::parse(opening_date_str).map_err(|e| {
        usage(
            format!("opening_date `{opening_date_str}`: {e:?}"),
            "\"opening_date\": \"YYYY-MM-DD\"",
        )
    })?;
    let sole_opening_source = match doc.get("sole_opening_source") {
        None => false,
        Some(Json::Bool(b)) => *b,
        Some(_) => {
            return Err(usage(
                "sole_opening_source must be a boolean",
                "\"sole_opening_source\": true|false",
            ));
        }
    };
    let lines = if doc.get("lines").is_none() && sole_opening_source {
        Vec::new()
    } else {
        parse_migration_tb_lines(book, doc.get("lines"), opening_date, "lines")?
    };
    let periods = match doc.get("periods") {
        None => Vec::new(),
        Some(Json::Arr(items)) => {
            let mut ps = Vec::with_capacity(items.len());
            for (i, p) in items.iter().enumerate() {
                let at = format!("periods[{i}]");
                only_fields(
                    p,
                    &["period", "period_code", "trial_balance", "lines"],
                    &at,
                    "`lines` are the balances at the end of the period",
                )?;
                let Some((_, Json::Str(code))) = one_of(p, &["period", "period_code"], &at)? else {
                    return Err(usage(
                        format!("{at}: `period` (or `period_code`) must be a string"),
                        "\"period\": \"FY2025-P12\"",
                    ));
                };
                let p_tb = match text_field(p, "trial_balance", &at)? {
                    Some(s_oid) => Oid(document::hex32(s_oid, "period.trial_balance")?),
                    None => trial_balance,
                };
                let p_lines = parse_migration_tb_lines(
                    book,
                    p.get("lines"),
                    opening_date,
                    &format!("{at}.lines"),
                )?;
                ps.push(fa_journal::PeriodBalance {
                    period_code: code.clone(),
                    trial_balance: p_tb,
                    lines: p_lines,
                });
            }
            ps
        }
        Some(_) => {
            return Err(usage(
                "`periods` must be a JSON array",
                "periods: [{\"period\": \"FY2025-P12\", \"lines\": [...]}]",
            ));
        }
    };
    let detail_base = match doc.get("detail_base") {
        None => Vec::new(),
        Some(v) => parse_migration_tb_lines(book, Some(v), opening_date, "detail_base")?,
    };
    Ok(fa_journal::RunBody {
        book_id: book.context().book_id,
        run_key,
        source_system,
        mode,
        trial_balance,
        opening_date,
        lines,
        periods,
        detail_base,
        sole_opening_source,
    })
}

fn run_mode_name(mode: fa_journal::RunMode) -> &'static str {
    match mode {
        fa_journal::RunMode::OpeningOnly => "OpeningOnly",
        fa_journal::RunMode::PeriodBalances => "PeriodBalances",
        fa_journal::RunMode::FullDetail => "FullDetail",
    }
}

fn emit_migration_controlled(
    out: &Out,
    action: &str,
    run_key: &str,
    tie_out_digest: &[u8; 32],
    controlled: &fa_journal::RunControlled,
) {
    let run_hex = format!("{:032x}", controlled.run.0);
    let ctrl_hex = format!("{:032x}", controlled.control_entry.0);
    let from_json = controlled.from.map_or(Json::Null, |st| s(st.name()));
    let to_name = controlled.to.name();
    let tie_hex = hex(tie_out_digest);
    out.event(
        "migration_controlled",
        vec![
            ("run_vid", s(&run_hex)),
            ("run_key", s(run_key)),
            ("action", s(action)),
            ("from", from_json),
            ("to", s(to_name)),
            ("control_entry", s(&ctrl_hex)),
            ("recorded_at", Json::Int(i128::from(controlled.recorded_at.0))),
            ("already_recorded", Json::Bool(controlled.already_recorded)),
            ("chunk_count", Json::Int(controlled.chunks.len() as i128)),
            ("tie_out_digest", s(&tie_hex)),
        ],
        &format!(
            "migration run `{run_key}` ({run_hex}): {action} -> {to_name} at {} (control entry {ctrl_hex})",
            controlled.recorded_at.0
        ),
    );
}

fn migration_capability(ctx: &Ctx<'_>, args: &Args, writing: bool) -> Result<Capability, Fail> {
    let ops: &[&str] = if writing {
        &["read", "post", "migrate"]
    } else {
        &["read"]
    };
    let capability = ctx.capability(args, ops)?;
    for name in ops {
        let op = fa_policy::Op::from_name(name)
            .ok_or_else(|| Fail::Internal("migration operation is not registered".into()))?;
        fa_policy::require(&capability, op, "migration run control")
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None)
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    Ok(capability)
}

fn admit_migration(
    book: &Book,
    principal: VId,
    capability: &Capability,
    writing: bool,
) -> Result<(), Fail> {
    fa_policy::admit_read(capability, principal, book.context().book_id)
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    if writing {
        fa_policy::admit(
            capability,
            &fa_policy::Intent {
                principal,
                trunk: true,
                op: fa_policy::Op::Migrate,
                book: book.context().book_id,
                legs: &[],
            },
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    // Current issuance and revocation precede input decoding, timestamp
    // resolution, run lookup and trusted facade planning.
    book.read_scope(principal, capability)??;
    Ok(())
}

pub(super) fn migrate_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(1).map(String::as_str) {
        Some("import") => crate::migration_import::import_cmd(ctx, args),
        Some("open") => {
            let who = ctx.principal(args);
            let capability = migration_capability(ctx, args, true)?;
            let files = &ctx.files;
            let mut parsed_open = None;
            let mut book = ctx.books.open_admitted(args, |book| {
                admit_migration(book, who, &capability, true)?;
                let path = args.require("--intent", "run.json (or - for stdin)")?;
                let text = files.read_text(path)?;
                let doc = parse_json(path, &text)?;
                let body = parse_migration_run_body(book, args, &doc)?;
                parsed_open = Some((doc, body));
                Ok(())
            })?;
            let (doc, body) = parsed_open.ok_or_else(|| {
                Fail::Internal("migration open intent missing after admission".into())
            })?;
            let key = args
                .flag("--key")
                .or_else(|| doc.get("idempotency_key").and_then(Json::as_str))
                .map(|k| k.as_bytes().to_vec())
                .unwrap_or_else(|| {
                    let key = format!("migrate:open:{}", body.run_key);
                    if key.len() <= fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES {
                        return key.into_bytes();
                    }
                    let digest = fa_model::domain_digest(
                        b"fa:migrate-open-key:v1",
                        &[body.run_key.as_bytes()],
                    );
                    hex(&digest).into_bytes()
                });
            let description_text = args
                .flag("--description")
                .or_else(|| doc.get("description").and_then(Json::as_str))
                .unwrap_or("");
            let description = book.seal_text(description_text)?;
            let mut citations = Vec::new();
            for doc_oid in body.documents() {
                let commit = book.document_commitment(&doc_oid)?.unwrap_or([0u8; 32]);
                citations.push(fa_model::EvidenceRef {
                    document_oid: doc_oid,
                    doc_commit: commit,
                    role: 1,
                });
            }
            let proposal =
                book.open_migration_proposal(who, &body, citations, &key, description)?;
            let body_digest = body.digest().map_err(BookError::Kernel)?;
            let controlled = book.open_migration_run(
                &body,
                fa_journal::RunControlRequest {
                    proposal,
                    capability,
                    approvals: Vec::new(),
                },
            )??;
            ctx.out.at_book(&book)?;
            emit_migration_controlled(&ctx.out, "open", &body.run_key, &body_digest, &controlled);
            Ok(())
        }
        Some("stage") => {
            let who = ctx.principal(args);
            let capability = migration_capability(ctx, args, true)?;
            let approval_flags = args.flag_all("--approval");
            let files = &ctx.files;
            enum StageInput {
                Plan(Box<(fa_model::EntryPayload, Vec<fa_model::ApprovalRef>)>),
                Intent(Json, String),
            }
            let mut stage_input = None;
            let mut book = ctx.books.open_admitted(args, |book| {
                admit_migration(book, who, &capability, true)?;
                if let Some(plan_path) = args.flag("--plan") {
                    if args.switch("--dry-run") || args.flag("--plan-out").is_some() {
                        return Err(usage(
                            "--plan commits a previously prepared stage plan; do not combine with --dry-run or --plan-out",
                            "fa migrate stage --plan <file> --approval <vid> --approval <vid>",
                        ));
                    }
                    let plan_bytes = read_plan_bytes(
                        files,
                        plan_path,
                        MIGRATE_PLAN_DOMAIN,
                        "migration stage",
                    )?;
                    let (run_vid, proposal) = decode_migrate_plan(&plan_bytes, 0, "stage")?;
                    if let Some(arg_run) = args
                        .positional
                        .get(2)
                        .map(String::as_str)
                        .or_else(|| args.flag("--run"))
                    {
                        let expected = resolve_migration_run_vid(book.context().book_id, arg_run);
                        if expected != run_vid {
                            return Err(usage(
                                format!(
                                    "{plan_path} stages into run {:032x}, not {:032x}",
                                    run_vid.0, expected.0
                                ),
                                "pass the stage plan prepared for this migration run",
                            ));
                        }
                    }
                    let digest = proposal
                        .proposal_digest()
                        .map_err(|e| Fail::Internal(format!("proposal digest: {e}")))?;
                    let approvals = approval_flags
                        .iter()
                        .map(|v| {
                            Ok(fa_model::ApprovalRef {
                                approval_vid: parse_vid(v, "--approval")?,
                                approved_digest: digest,
                            })
                        })
                        .collect::<Result<Vec<_>, Fail>>()?;
                    stage_input = Some(StageInput::Plan(Box::new((proposal, approvals))));
                } else {
                    let path = args.require("--intent", "chunk.json (or - for stdin)")?;
                    let text = files.read_text(path)?;
                    let doc = parse_json(path, &text)?;
                    if !matches!(&doc, Json::Obj(_)) {
                        return Err(usage(
                            "migration chunk intent must be a JSON object",
                            "fa robot-docs examples",
                        ));
                    }
                    let run_str = args
                        .positional
                        .get(2)
                        .map(String::as_str)
                        .or_else(|| args.flag("--run"))
                        .or_else(|| doc.get("run").and_then(Json::as_str))
                        .or_else(|| doc.get("run_key").and_then(Json::as_str))
                        .ok_or_else(|| {
                            usage(
                                "`fa migrate stage` needs a migration run key or vid (`--run <key|vid>` or positional)",
                                "fa migrate stage <run_key_or_vid> --intent chunk.json --book <dir> --json",
                            )
                        })?
                        .to_string();
                    stage_input = Some(StageInput::Intent(doc, run_str));
                }
                Ok(())
            })?;
            let (doc, run_str) = match stage_input.ok_or_else(|| {
                Fail::Internal("migration stage input missing after admission".into())
            })? {
                StageInput::Plan(boxed) => {
                    let (proposal, approvals) = *boxed;
                    let posted = book.post(PostRequest {
                        proposal,
                        approvals,
                        plan_certificate: None,
                        capability,
                    })??;
                    ctx.out.at_book(&book)?;
                    return emit_posted(&ctx.out, posted, "Migration", false, None, None);
                }
                StageInput::Intent(doc, run_str) => (doc, run_str),
            };
            let Json::Obj(raw_fields) = &doc else {
                return Err(usage(
                    "migration chunk intent must be a JSON object",
                    "fa robot-docs examples",
                ));
            };
            let book_id = book.context().book_id;
            let run_vid = resolve_migration_run_vid(book_id, &run_str);
            let run_row = book.migration_run(&capability, run_vid, None)??;
            let mut filtered = Vec::new();
            let mut has_class = false;
            let mut has_period = false;
            for (k, v) in raw_fields {
                if matches!(
                    k.as_str(),
                    "run"
                        | "run_key"
                        | "source_system"
                        | "source_id"
                        | "source_recorded_at_ns"
                        | "source_entered_by"
                        | "source_approved_by"
                        | "batch_oid"
                ) {
                    continue;
                }
                if k == "class" {
                    has_class = true;
                }
                if k == "effective_period" {
                    has_period = true;
                }
                filtered.push((k.clone(), v.clone()));
            }
            if !has_class {
                filtered.push(("class".to_string(), s("Migration")));
            }
            if !has_period && let Some(p_flag) = args.flag("--period") {
                filtered.push(("effective_period".to_string(), s(p_flag)));
            }
            let post_doc = Json::Obj(filtered);
            let mut proposal = build_proposal_from_intent(
                &ctx.out,
                &mut book,
                args,
                &post_doc,
                who,
                capability.clone(),
            )?;
            proposal.class = EntryClass::MIGRATION;
            const CHUNK: &str = "migration chunk";
            let source_system = text_field(&doc, "source_system", CHUNK)?
                .map(str::to_string)
                .or_else(|| run_row.as_ref().map(|r| r.body.source_system.clone()))
                .unwrap_or_else(|| "legacy".to_string());
            let default_source_id = String::from_utf8_lossy(&proposal.idempotency_key).into_owned();
            let source_id_str = text_field(&doc, "source_id", CHUNK)?.unwrap_or(&default_source_id);
            let source_id = book.seal_text(source_id_str)?;
            let source_recorded_at_ns = match doc.get("source_recorded_at_ns") {
                None | Some(Json::Null) => None,
                Some(Json::Int(n)) => Some(i64::try_from(*n).map_err(|_| {
                    usage(
                        "source_recorded_at_ns must fit in i64",
                        "\"source_recorded_at_ns\": 1700000000000000000",
                    )
                })?),
                Some(_) => {
                    return Err(usage(
                        "source_recorded_at_ns must be an integer",
                        "\"source_recorded_at_ns\": 1700000000000000000",
                    ));
                }
            };
            let source_entered_by = match text_field(&doc, "source_entered_by", CHUNK)? {
                Some(v) => Some(book.seal_text(v)?),
                None => None,
            };
            let source_approved_by = match text_field(&doc, "source_approved_by", CHUNK)? {
                Some(v) => Some(book.seal_text(v)?),
                None => None,
            };
            let batch_oid = match text_field(&doc, "batch_oid", CHUNK)? {
                Some(b_str) => Oid(document::hex32(b_str, "batch_oid")?),
                // A rate values the chunk; it is not where the chunk came from.
                None => proposal
                    .evidence
                    .iter()
                    .find(|e| e.role != fa_journal::fx::RATE_EVIDENCE_ROLE)
                    .map(|e| e.document_oid)
                    .or_else(|| run_row.as_ref().map(|r| r.body.trial_balance))
                    .unwrap_or(Oid([0u8; 32])),
            };
            proposal.origin = EntryOrigin::Migration {
                run_ref: run_vid,
                source_system,
                source_id,
                source_recorded_at_ns,
                source_entered_by,
                source_approved_by,
                batch_oid,
            };
            let digest = proposal
                .proposal_digest()
                .map_err(|e| Fail::Internal(format!("proposal digest: {e}")))?;
            if args.switch("--dry-run") || args.flag("--plan-out").is_some() {
                if !approval_flags.is_empty() {
                    return Err(usage(
                        "--dry-run / --plan-out prepares a migration stage plan and commits nothing",
                        "commit it with `fa migrate stage --plan <file> --approval <vid> --approval <vid>`",
                    ));
                }
                // Two people sign this plan next: say now what its commit
                // would refuse, above all a period that is not Locked yet.
                book.rehearse_migration_chunk(proposal.clone(), &capability)??;
                let name = String::from_utf8_lossy(&proposal.idempotency_key);
                crate::fx::warn_unvalued_import(
                    &book,
                    &ctx.out,
                    std::iter::once((format!("chunk `{name}`"), &proposal)),
                    "prepare the chunk again",
                );
                let bytes = encode_migrate_plan(0, run_vid, &proposal)?;
                let plan_out = args.flag("--plan-out");
                if let Some(out_path) = plan_out {
                    write_post_plan(&ctx.files, out_path, &bytes)?;
                }
                ctx.out.at_book(&book)?;
                let run_hex = format!("{:032x}", run_vid.0);
                let digest_hex = hex(&digest);
                ctx.out.event(
                    "migration_planned",
                    vec![
                        ("run_vid", s(&run_hex)),
                        ("action", s("stage")),
                        ("proposal_digest", s(&digest_hex)),
                        ("tie_out_digest", Json::Null),
                        ("chunk_count", Json::Int(0)),
                        ("bytes", s(hex(&bytes))),
                        ("plan", plan_out.map_or(Json::Null, s)),
                    ],
                    &format!(
                        "planned migration chunk for run {run_hex}; approvals bind proposal {digest_hex}"
                    ),
                );
                return Ok(());
            }
            let approvals = approval_flags
                .iter()
                .map(|v| {
                    Ok(fa_model::ApprovalRef {
                        approval_vid: parse_vid(v, "--approval")?,
                        approved_digest: digest,
                    })
                })
                .collect::<Result<Vec<_>, Fail>>()?;
            let posted = book.post(PostRequest {
                proposal,
                approvals,
                plan_certificate: None,
                capability,
            })??;
            ctx.out.at_book(&book)?;
            emit_posted(&ctx.out, posted, "Migration", false, None, None)
        }
        Some(sub @ ("finalize" | "abandon")) => {
            let is_finalize = sub == "finalize";
            let kind = if is_finalize {
                fa_journal::migration::kind::FINALIZE
            } else {
                fa_journal::migration::kind::ABANDON
            };
            let plan_tag: u8 = if is_finalize { 1 } else { 2 };
            let who = ctx.principal(args);
            let capability = migration_capability(ctx, args, true)?;
            let approval_flags = args.flag_all("--approval");
            let files = &ctx.files;
            enum TransitionInput {
                Plan(Box<(VId, fa_model::EntryPayload)>),
                RunStr(String),
            }
            let mut transition_input = None;
            let mut book = ctx.books.open_admitted(args, |book| {
                admit_migration(book, who, &capability, true)?;
                if let Some(plan_path) = args.flag("--plan") {
                    if args.switch("--dry-run") || args.flag("--plan-out").is_some() {
                        return Err(usage(
                            format!(
                                "--plan commits a previously prepared {sub} plan; do not combine with --dry-run or --plan-out"
                            ),
                            format!("fa migrate {sub} --plan <file>"),
                        ));
                    }
                    let plan_bytes = read_plan_bytes(
                        files,
                        plan_path,
                        MIGRATE_PLAN_DOMAIN,
                        &format!("migration {sub}"),
                    )?;
                    let (plan_run, decoded) = decode_migrate_plan(&plan_bytes, plan_tag, sub)?;
                    if let Some(arg_run) = args
                        .positional
                        .get(2)
                        .map(String::as_str)
                        .or_else(|| args.flag("--run"))
                    {
                        let expected = resolve_migration_run_vid(book.context().book_id, arg_run);
                        if expected != plan_run {
                            return Err(usage(
                                format!(
                                    "{plan_path} plans {sub} of run {:032x}, not {:032x}",
                                    plan_run.0, expected.0
                                ),
                                "pass the migration plan prepared for this run",
                            ));
                        }
                    }
                    transition_input = Some(TransitionInput::Plan(Box::new((plan_run, decoded))));
                } else {
                    if (args.switch("--dry-run") || args.flag("--plan-out").is_some())
                        && !approval_flags.is_empty()
                    {
                        return Err(usage(
                            format!(
                                "--dry-run / --plan-out prepares a migration {sub} plan and commits nothing"
                            ),
                            format!("commit it with `fa migrate {sub} --plan <file>`"),
                        ));
                    }
                    let run_str = args
                        .positional
                        .get(2)
                        .map(String::as_str)
                        .or_else(|| args.flag("--run"))
                        .ok_or_else(|| {
                            usage(
                                format!("`fa migrate {sub}` needs a migration run key or vid"),
                                format!("fa migrate {sub} <run_key_or_vid> --book <dir> --json"),
                            )
                        })?
                        .to_string();
                    transition_input = Some(TransitionInput::RunStr(run_str));
                }
                Ok(())
            })?;
            let book_id = book.context().book_id;
            let (run_vid, proposal) = match transition_input.ok_or_else(|| {
                Fail::Internal("migration transition input missing after admission".into())
            })? {
                TransitionInput::Plan(boxed) => *boxed,
                TransitionInput::RunStr(run_str) => {
                    let r_vid = resolve_migration_run_vid(book_id, &run_str);
                    let key = args
                        .flag("--key")
                        .map(|k| k.as_bytes().to_vec())
                        .unwrap_or_else(|| format!("migrate:{sub}:{:032x}", r_vid.0).into_bytes());
                    let description = book.seal_text(args.flag("--description").unwrap_or(""))?;
                    let planned = book.plan_migration_transition(
                        &capability,
                        r_vid,
                        kind,
                        who,
                        &key,
                        description,
                    )??;
                    (r_vid, planned)
                }
            };
            let digest = proposal
                .proposal_digest()
                .map_err(|e| Fail::Internal(format!("proposal digest: {e}")))?;
            let tie_out_digest = match &proposal.control {
                Some(ControlPayload::MigrationControl { tie_out_digest, .. }) => *tie_out_digest,
                _ => [0u8; 32],
            };
            let run_row = book.migration_run(&capability, run_vid, None)??;
            let chunk_count = match &run_row {
                Some(r) => book.migration_tie_out(&capability, r, None)??.chunks.len(),
                None => 0,
            };
            if args.switch("--dry-run") || args.flag("--plan-out").is_some() {
                if !approval_flags.is_empty() {
                    return Err(usage(
                        format!(
                            "--dry-run / --plan-out prepares a migration {sub} plan and commits nothing"
                        ),
                        format!("commit it with `fa migrate {sub} --plan <file>`"),
                    ));
                }
                let bytes = encode_migrate_plan(plan_tag, run_vid, &proposal)?;
                let plan_out = args.flag("--plan-out");
                if let Some(out_path) = plan_out {
                    write_post_plan(&ctx.files, out_path, &bytes)?;
                }
                ctx.out.at_book(&book)?;
                let run_hex = format!("{:032x}", run_vid.0);
                let digest_hex = hex(&digest);
                let tie_hex = hex(&tie_out_digest);
                ctx.out.event(
                    "migration_planned",
                    vec![
                        ("run_vid", s(&run_hex)),
                        ("action", s(sub)),
                        ("proposal_digest", s(&digest_hex)),
                        ("tie_out_digest", s(&tie_hex)),
                        ("chunk_count", Json::Int(chunk_count as i128)),
                        ("bytes", s(hex(&bytes))),
                        ("plan", plan_out.map_or(Json::Null, s)),
                    ],
                    &format!(
                        "planned {sub} of migration run {run_hex} ({chunk_count} chunk(s), tie-out {tie_hex}); approvals bind proposal {digest_hex}"
                    ),
                );
                return Ok(());
            }
            let approvals = approval_flags
                .iter()
                .map(|v| {
                    Ok(fa_model::ApprovalRef {
                        approval_vid: parse_vid(v, "--approval")?,
                        approved_digest: digest,
                    })
                })
                .collect::<Result<Vec<_>, Fail>>()?;
            let controlled = book.transition_migration_run(fa_journal::RunControlRequest {
                proposal,
                capability,
                approvals,
            })??;
            ctx.out.at_book(&book)?;
            let run_key = run_row
                .as_ref()
                .map(|r| r.body.run_key.as_str())
                .unwrap_or("");
            emit_migration_controlled(&ctx.out, sub, run_key, &tie_out_digest, &controlled);
            Ok(())
        }
        Some("show") => {
            let who = ctx.principal(args);
            let capability = migration_capability(ctx, args, false)?;
            let run_str = args
                .positional
                .get(2)
                .map(String::as_str)
                .or_else(|| args.flag("--run"))
                .ok_or_else(|| {
                    usage(
                        "`fa migrate show` needs a migration run key or vid",
                        "fa migrate show <run_key_or_vid> --book <dir> --json",
                    )
                })?;
            let mut resolved_known_at = None;
            let book = ctx.books.open_admitted_unstamped(args, |book| {
                admit_migration(book, who, &capability, false)?;
                let (known_at, _requested_utc_ns) =
                    known_at_flag(args, book, &ctx.out, &capability)?;
                reject_future_whole_book_prefix(book, &capability, known_at)?;
                resolved_known_at = Some(known_at);
                Ok(())
            })?;
            let known_at = resolved_known_at.flatten();
            if let Some(seq) = known_at {
                ctx.out.at_prefix(&book, seq);
            } else {
                ctx.out.at_book(&book)?;
            }
            let run_vid = resolve_migration_run_vid(book.context().book_id, run_str);
            let Some(run) = book.migration_run(&capability, run_vid, known_at)?? else {
                return Err(Refusal::new(
                    fa_journal::refusal::code::MIGRATION_OUTSIDE_RUN,
                    exit::REFUSAL,
                    format!("no migration run {:032x} in this book", run_vid.0),
                    "plan §8.6 (MigrationRun)",
                    "open the run first with `fa migrate open`",
                )
                .into());
            };
            let tie = book.migration_tie_out(&capability, &run, known_at)??;
            let hist_units = known_at.map(|seq| units_at_known_at(&book, seq));
            let units = hist_units.as_deref().unwrap_or(&book.context().units);
            let run_hex = format!("{:032x}", run.vid.0);
            let chunks_json: Vec<Json> = tie
                .chunks
                .iter()
                .map(|c| {
                    obj(vec![
                        ("vid", s(format!("{:032x}", c.vid.0))),
                        ("proposal_digest", s(hex(&c.proposal_digest))),
                        ("recorded_at", Json::Int(i128::from(c.recorded_at.0))),
                    ])
                })
                .collect();
            let mut mismatches_json = Vec::with_capacity(tie.mismatches.len());
            for m in &tie.mismatches {
                let unit_code = units
                    .get(m.unit)
                    .map(|u| u.code.clone())
                    .unwrap_or_else(|| format!("{}", m.unit.0));
                let declared_s = render_amount(Amount::new(m.unit, m.declared), units)?;
                let folded_s = render_amount(Amount::new(m.unit, m.folded), units)?;
                mismatches_json.push(obj(vec![
                    ("period", m.period.as_deref().map_or(Json::Null, s)),
                    ("account_code", s(&m.account_code)),
                    ("unit", s(&unit_code)),
                    ("declared", s(&declared_s)),
                    ("folded", s(&folded_s)),
                ]));
            }
            let ties_out = tie.mismatches.is_empty();
            let tie_hex = hex(&tie.digest);
            ctx.out.event(
                "migration_run",
                vec![
                    ("run_vid", s(&run_hex)),
                    ("run_key", s(&run.body.run_key)),
                    ("source_system", s(&run.body.source_system)),
                    ("mode", s(run_mode_name(run.body.mode))),
                    ("state", s(run.state.name())),
                    ("opened_at", Json::Int(i128::from(run.opened_at.0))),
                    ("opening_date", s(run.body.opening_date.render())),
                    ("trial_balance_oid", s(hex(&run.body.trial_balance.0))),
                    ("chunk_count", Json::Int(tie.chunks.len() as i128)),
                    ("chunks", Json::Arr(chunks_json)),
                    ("tie_out_digest", s(&tie_hex)),
                    ("ties_out", Json::Bool(ties_out)),
                    ("mismatches", Json::Arr(mismatches_json)),
                ],
                &format!(
                    "migration run `{}` ({run_hex}): {} · mode {} · {} chunk(s) · ties_out={ties_out}",
                    run.body.run_key,
                    run.state.name(),
                    run_mode_name(run.body.mode),
                    tie.chunks.len()
                ),
            );
            Ok(())
        }
        other => Err(unhandled("migrate", other)),
    }
}
