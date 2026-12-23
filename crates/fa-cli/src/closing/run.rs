//! Durable close task execution and restart inspection.

use std::collections::BTreeSet;
use std::io::Read;

use fa::{CloseRunStop, CloseRunTransition, ReviewedCloseAction, ReviewedCloseTask};
use fa_journal::close_run::{CloseRunView, CloseTaskReceipt};
use fa_model::{ApprovalRef, CloseTaskBodyAction};
use fa_time::PeriodTransition;

use super::{known_at, options, required};
use crate::args::Args;
use crate::cli::{
    Ctx, Fail, Files, Stdin, hex, parse_digest, parse_vid, read_plan_bytes, usage, write_post_plan,
};
use crate::json::{Json, obj, s};

const EXAMPLE: &str = "fa close start --run december --period FY2026-P12 --tasks tasks.json";
const MAX_TASK_INPUT_BYTES: usize = 65_536;
const ACTION_FIELDS: &[&str] = &[
    "certificate",
    "draft",
    "transition",
    "verify_year_end_close",
    "verify_bank_reconciliation",
    "verify_bank_instrument_coverage",
    "require_current_statement_issuance",
    "post_recurring",
];

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum TaskAction {
    Reviewed(ReviewedCloseAction),
    Draft(String),
    DiscoverBankCoverage,
}

struct TaskInput {
    id: String,
    depends_on: Vec<String>,
    action: TaskAction,
}

fn task_input(files: &Files, input: &str) -> Result<String, Fail> {
    if super::inline_task_input(input) {
        if input.len() > MAX_TASK_INPUT_BYTES {
            return Err(usage("close task input exceeds 64 KiB", EXAMPLE));
        }
        return Ok(input.to_string());
    }
    let read = |reader: &mut dyn Read| -> Result<Vec<u8>, Fail> {
        let mut bytes = Vec::new();
        reader
            .take(MAX_TASK_INPUT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| usage(format!("{input}: {error}"), EXAMPLE))?;
        Ok(bytes)
    };
    let bytes = if input == "-" {
        match &files.stdin {
            Stdin::Forwarded(bytes) if bytes.len() <= MAX_TASK_INPUT_BYTES => bytes.clone(),
            Stdin::Forwarded(_) => return Err(usage("close task input exceeds 64 KiB", EXAMPLE)),
            Stdin::Missing => return Err(usage("--tasks - needs JSON on stdin", EXAMPLE)),
            Stdin::Process => read(&mut std::io::stdin().lock())?,
        }
    } else {
        let mut file = std::fs::File::open(files.resolve(input))
            .map_err(|error| usage(format!("{input}: {error}"), EXAMPLE))?;
        read(&mut file)?
    };
    if bytes.len() > MAX_TASK_INPUT_BYTES {
        return Err(usage("close task input exceeds 64 KiB", EXAMPLE));
    }
    String::from_utf8(bytes).map_err(|_| usage("close task input must be UTF-8 JSON", EXAMPLE))
}

enum CloseChecklist {
    Explicit(Vec<TaskInput>),
    StatementPackage {
        audience: fa_journal::IssuedTo,
        transition: PeriodTransition,
        options: fa::StatementPackageOptions,
    },
}

fn parse_transition(value: &str) -> Result<PeriodTransition, Fail> {
    match value {
        "soft-close" => Ok(PeriodTransition::SoftClose),
        "close" => Ok(PeriodTransition::Close),
        "lock" => Ok(PeriodTransition::Lock),
        other => Err(usage(
            format!("unsupported close task transition {other}"),
            "use soft-close, close or lock",
        )),
    }
}

fn checklist(text: &str) -> Result<CloseChecklist, Fail> {
    if text.len() > MAX_TASK_INPUT_BYTES {
        return Err(usage("close task input exceeds 64 KiB", EXAMPLE));
    }
    let value = crate::json::parse(text)
        .map_err(|error| usage(format!("invalid close task JSON: {error}"), EXAMPLE))?;
    if let Json::Obj(fields) = &value {
        if fields.iter().any(|(key, _)| {
            !matches!(
                key.as_str(),
                "statement_package"
                    | "transition"
                    | "include_active_definitions"
                    | "include_cash_flow"
                    | "include_equity_roll_forward"
                    | "complete"
            )
        }) {
            return Err(usage(
                "a statement package accepts statement_package, transition and optional include_active_definitions, include_cash_flow, include_equity_roll_forward or complete",
                EXAMPLE,
            ));
        }
        let audience = value
            .get("statement_package")
            .and_then(Json::as_str)
            .and_then(fa_journal::IssuedTo::parse)
            .ok_or_else(|| {
                usage(
                    "statement_package must name a registered issuance audience",
                    EXAMPLE,
                )
            })?;
        let transition = value
            .get("transition")
            .and_then(Json::as_str)
            .ok_or_else(|| {
                usage(
                    "a statement package requires its terminal transition",
                    EXAMPLE,
                )
            })?;
        let complete = match value.get("complete") {
            None => false,
            Some(Json::Bool(flag)) => *flag,
            Some(_) => return Err(usage("complete must be true or false", EXAMPLE)),
        };
        let include_active_definitions = match value.get("include_active_definitions") {
            None => complete,
            Some(Json::Bool(include)) => {
                if complete && !*include {
                    return Err(usage(
                        "complete: true cannot be combined with include_active_definitions: false",
                        EXAMPLE,
                    ));
                }
                *include
            }
            Some(_) => {
                return Err(usage(
                    "include_active_definitions must be true or false",
                    EXAMPLE,
                ));
            }
        };
        let include_cash_flow = match value.get("include_cash_flow") {
            None => complete,
            Some(Json::Bool(include)) => {
                if complete && !*include {
                    return Err(usage(
                        "complete: true cannot be combined with include_cash_flow: false",
                        EXAMPLE,
                    ));
                }
                *include
            }
            Some(_) => {
                return Err(usage("include_cash_flow must be true or false", EXAMPLE));
            }
        };
        let include_equity_roll_forward = match value.get("include_equity_roll_forward") {
            None => {
                if complete {
                    fa::EquityRollForwardInclusion::IfApplicable
                } else {
                    fa::EquityRollForwardInclusion::Exclude
                }
            }
            Some(Json::Bool(true)) => fa::EquityRollForwardInclusion::Require,
            Some(Json::Bool(false)) => {
                if complete {
                    return Err(usage(
                        "complete: true cannot be combined with include_equity_roll_forward: false",
                        EXAMPLE,
                    ));
                }
                fa::EquityRollForwardInclusion::Exclude
            }
            Some(Json::Str(mode)) if mode == "if-applicable" => {
                fa::EquityRollForwardInclusion::IfApplicable
            }
            Some(_) => {
                return Err(usage(
                    "include_equity_roll_forward must be true, false or \"if-applicable\"",
                    EXAMPLE,
                ));
            }
        };
        return Ok(CloseChecklist::StatementPackage {
            audience,
            transition: parse_transition(transition)?,
            options: fa::StatementPackageOptions {
                include_active_definitions,
                include_cash_flow,
                include_equity_roll_forward,
            },
        });
    }
    let rows = value
        .as_arr()
        .ok_or_else(|| usage("--tasks is a JSON array of task objects", EXAMPLE))?;
    if rows.is_empty() || rows.len() > fa_model::limits::MAX_CLOSE_RUN_TASKS {
        return Err(usage(
            format!(
                "a close graph needs 1..={} tasks (max_close_run_tasks={}); received {}",
                fa_model::limits::MAX_CLOSE_RUN_TASKS,
                fa_model::limits::MAX_CLOSE_RUN_TASKS,
                rows.len(),
            ),
            "supply a nonempty task array within the registered count and canonical byte bounds; split larger checklists into separately named reviewed runs",
        ));
    }
    let mut tasks = Vec::with_capacity(rows.len());
    for row in rows {
        let Json::Obj(fields) = row else {
            return Err(usage("every close task must be an object", EXAMPLE));
        };
        if let Some((key, _)) = fields.iter().find(|(key, _)| {
            !matches!(key.as_str(), "id" | "depends_on") && !ACTION_FIELDS.contains(&key.as_str())
        }) {
            return Err(usage(
                format!("unsupported close task field {key}"),
                EXAMPLE,
            ));
        }
        let string = |key: &str| {
            row.get(key)
                .and_then(Json::as_str)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    usage(
                        format!("close task {key} must be a nonempty string"),
                        EXAMPLE,
                    )
                })
        };
        let id = string("id")?.to_string();
        let depends_on = match row.get("depends_on") {
            None => Vec::new(),
            Some(Json::Arr(values)) => values
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .filter(|value| !value.is_empty())
                        .map(String::from)
                        .ok_or_else(|| usage("each dependency must name a task ID", EXAMPLE))
                })
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => return Err(usage("depends_on must be an array of task IDs", EXAMPLE)),
        };
        let mut actions = ACTION_FIELDS
            .iter()
            .filter_map(|field| row.get(field).map(|value| (*field, value)));
        let (Some(action), None) = (actions.next(), actions.next()) else {
            return Err(usage(
                format!(
                    "each close task names exactly one action: {}",
                    ACTION_FIELDS.join(", ")
                ),
                EXAMPLE,
            ));
        };
        let action = match action {
            ("draft", _) => {
                tasks.push(TaskInput {
                    id,
                    depends_on,
                    action: TaskAction::Draft(string("draft")?.into()),
                });
                continue;
            }
            ("certificate", _) => {
                let certificate = string("certificate")?;
                let digest = certificate.strip_prefix("C:").unwrap_or(certificate);
                ReviewedCloseAction::DraftCertificate(parse_digest(digest, "certificate")?)
            }
            ("transition", _) => {
                ReviewedCloseAction::PeriodTransition(parse_transition(string("transition")?)?)
            }
            ("verify_year_end_close", Json::Int(year)) => ReviewedCloseAction::VerifyYearEndClose {
                fiscal_year: i32::try_from(*year).map_err(|_| {
                    usage(
                        "verify_year_end_close needs a fiscal year within the i32 range",
                        EXAMPLE,
                    )
                })?,
            },
            ("verify_year_end_close", _) => {
                return Err(usage(
                    "verify_year_end_close must be an integer fiscal year",
                    EXAMPLE,
                ));
            }
            ("verify_bank_reconciliation", _) => {
                let manifest = string("verify_bank_reconciliation")?;
                let digest = manifest.strip_prefix("D:").unwrap_or(manifest);
                ReviewedCloseAction::VerifyBankReconciliation {
                    manifest_oid: fa_model::Oid(parse_digest(
                        digest,
                        "verify_bank_reconciliation",
                    )?),
                }
            }
            ("verify_bank_instrument_coverage", Json::Bool(true)) => {
                tasks.push(TaskInput {
                    id,
                    depends_on,
                    action: TaskAction::DiscoverBankCoverage,
                });
                continue;
            }
            ("verify_bank_instrument_coverage", Json::Arr(values)) => {
                if values.len() > fa_model::close_run::MAX_BANK_INSTRUMENT_COVERAGE {
                    return Err(usage(
                        "bank instrument coverage exceeds the bounded manifest count",
                        EXAMPLE,
                    ));
                }
                let mut manifest_oids = values
                    .iter()
                    .map(|value| {
                        let manifest = value.as_str().ok_or_else(|| {
                            usage(
                                "each bank instrument coverage manifest must be a document OID",
                                EXAMPLE,
                            )
                        })?;
                        let digest = manifest.strip_prefix("D:").unwrap_or(manifest);
                        Ok(fa_model::Oid(parse_digest(
                            digest,
                            "verify_bank_instrument_coverage",
                        )?))
                    })
                    .collect::<Result<Vec<_>, Fail>>()?;
                manifest_oids.sort_unstable_by_key(|oid| oid.0);
                if manifest_oids.windows(2).any(|pair| pair[0] == pair[1]) {
                    return Err(usage(
                        "bank instrument coverage names the same manifest twice",
                        EXAMPLE,
                    ));
                }
                ReviewedCloseAction::VerifyBankInstrumentCoverage { manifest_oids }
            }
            ("verify_bank_instrument_coverage", _) => {
                return Err(usage(
                    "verify_bank_instrument_coverage needs true for discovery or an array of document OIDs",
                    EXAMPLE,
                ));
            }
            ("require_current_statement_issuance", Json::Int(value)) => {
                let ordinal = u32::try_from(*value).ok().filter(|ordinal| *ordinal > 0)
                    .ok_or_else(|| usage(
                        "require_current_statement_issuance needs a positive u32 issuance ordinal",
                        EXAMPLE,
                    ))?;
                ReviewedCloseAction::RequireCurrentStatementIssuance { ordinal }
            }
            ("require_current_statement_issuance", _) => {
                return Err(usage(
                    "require_current_statement_issuance must be an integer issuance ordinal",
                    EXAMPLE,
                ));
            }
            ("post_recurring", Json::Int(value)) => {
                let seq = u64::try_from(*value)
                    .ok()
                    .filter(|seq| *seq > 0)
                    .ok_or_else(|| {
                        usage("post_recurring needs a positive recorded sequence", EXAMPLE)
                    })?;
                ReviewedCloseAction::PostRecurring {
                    source_known_at: fgdb_types::CommitSeq(seq),
                }
            }
            ("post_recurring", _) => {
                return Err(usage(
                    "post_recurring must be an integer recorded sequence",
                    EXAMPLE,
                ));
            }
            _ => return Err(Fail::Internal("unrecognized close action".into())),
        };
        tasks.push(TaskInput {
            id,
            depends_on,
            action: TaskAction::Reviewed(action),
        });
    }
    Ok(CloseChecklist::Explicit(tasks))
}

fn receipt_json(receipt: &CloseTaskReceipt) -> Json {
    obj(vec![
        ("record", s(format!("{:032x}", receipt.record.0))),
        ("effect", s(format!("{:032x}", receipt.effect.0))),
        ("recorded_at", Json::Int(i128::from(receipt.recorded_at.0))),
        ("principal", s(format!("{:032x}", receipt.principal.0))),
    ])
}

fn view_json(view: &CloseRunView) -> Json {
    let tasks = view
        .tasks
        .iter()
        .map(|task| {
            let definition = view
                .body
                .tasks
                .iter()
                .find(|definition| definition.id == task.id);
            let (kind, draft, certificate, transition, fiscal_year, bank_manifest_oid) =
                match definition.map(|definition| &definition.action) {
                    Some(CloseTaskBodyAction::PromoteDraft {
                        name,
                        certificate_digest,
                        ..
                    }) => (
                        "promote-draft",
                        s(name),
                        s(format!("C:{}", hex(certificate_digest))),
                        Json::Null,
                        Json::Null,
                        Json::Null,
                    ),
                    Some(CloseTaskBodyAction::PeriodTransition { to }) => (
                        "period-transition",
                        Json::Null,
                        Json::Null,
                        s(match to {
                            2 => "soft-close",
                            3 => "close",
                            4 => "lock",
                            _ => "invalid",
                        }),
                        Json::Null,
                        Json::Null,
                    ),
                    Some(CloseTaskBodyAction::VerifyYearEndClose { fiscal_year }) => (
                        "verify-year-end-close",
                        Json::Null,
                        Json::Null,
                        Json::Null,
                        Json::Int(i128::from(*fiscal_year)),
                        Json::Null,
                    ),
                    Some(CloseTaskBodyAction::VerifyBankReconciliation { manifest_oid }) => (
                        "verify-bank-reconciliation",
                        Json::Null,
                        Json::Null,
                        Json::Null,
                        Json::Null,
                        s(hex(&manifest_oid.0)),
                    ),
                    Some(CloseTaskBodyAction::VerifyBankInstrumentCoverage { .. }) => (
                        "verify-bank-instrument-coverage",
                        Json::Null,
                        Json::Null,
                        Json::Null,
                        Json::Null,
                        Json::Null,
                    ),
                    Some(CloseTaskBodyAction::RequireCurrentStatementIssuance { .. }) => (
                        "require-current-statement-issuance",
                        Json::Null,
                        Json::Null,
                        Json::Null,
                        Json::Null,
                        Json::Null,
                    ),
                    Some(CloseTaskBodyAction::PostRecurring(_)) => (
                        "post-recurring",
                        Json::Null,
                        Json::Null,
                        Json::Null,
                        Json::Null,
                        Json::Null,
                    ),
                    None => (
                        "invalid",
                        Json::Null,
                        Json::Null,
                        Json::Null,
                        Json::Null,
                        Json::Null,
                    ),
                };
            obj(vec![
                ("vid", s(format!("{:032x}", task.vid.0))),
                ("id", s(&task.id)),
                ("kind", s(kind)),
                ("draft", draft),
                ("certificate", certificate),
                ("transition", transition),
                ("fiscal_year", fiscal_year),
                ("bank_manifest_oid", bank_manifest_oid),
                (
                    "issuance_ordinal",
                    match definition.map(|definition| &definition.action) {
                        Some(CloseTaskBodyAction::RequireCurrentStatementIssuance { ordinal }) => {
                            Json::Int(i128::from(*ordinal))
                        }
                        _ => Json::Null,
                    },
                ),
                (
                    "bank_manifest_oids",
                    match definition.map(|definition| &definition.action) {
                        Some(CloseTaskBodyAction::VerifyBankInstrumentCoverage {
                            manifest_oids,
                        }) => Json::Arr(manifest_oids.iter().map(|oid| s(hex(&oid.0))).collect()),
                        _ => Json::Null,
                    },
                ),
                (
                    "depends_on",
                    Json::Arr(definition.map_or_else(Vec::new, |definition| {
                        definition.depends_on.iter().map(s).collect()
                    })),
                ),
                ("ready", Json::Bool(task.ready)),
                (
                    "completion",
                    task.completion.as_ref().map_or(Json::Null, receipt_json),
                ),
                (
                    "rehearsal",
                    task.rehearsal
                        .as_ref()
                        .map_or(Json::Null, |digest| s(hex(digest))),
                ),
            ])
        })
        .collect();
    obj(vec![
        ("vid", s(format!("{:032x}", view.vid.0))),
        ("name", s(&view.body.name)),
        ("period", s(&view.body.period)),
        ("owner", s(format!("{:032x}", view.body.owner.0))),
        ("opened_at", Json::Int(i128::from(view.opened_at.0))),
        ("complete", Json::Bool(view.complete)),
        ("tasks", Json::Arr(tasks)),
        (
            "reviews",
            Json::Arr(
                view.reviews
                    .iter()
                    .map(|review| {
                        obj(vec![
                            ("record", s(format!("{:032x}", review.record.0))),
                            ("certificate", s(hex(&review.certificate))),
                            ("recorded_at", Json::Int(i128::from(review.recorded_at.0))),
                            ("principal", s(format!("{:032x}", review.principal.0))),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

fn summary(view: &CloseRunView) -> String {
    let completed = view
        .tasks
        .iter()
        .filter(|task| task.completion.is_some())
        .count();
    let mut lines = vec![format!(
        "close {} for {}: {completed}/{} tasks complete{}",
        view.body.name,
        view.body.period,
        view.tasks.len(),
        if view.complete { " (complete)" } else { "" },
    )];
    if let Some(review) = view.reviews.last() {
        lines.push(format!(
            "selected combined review C:{} ({} retained selection{})",
            hex(&review.certificate),
            view.reviews.len(),
            if view.reviews.len() == 1 { "" } else { "s" },
        ));
    }
    for task in &view.tasks {
        let state = if task.completion.is_some() {
            "complete"
        } else if task.ready {
            "ready"
        } else {
            "blocked"
        };
        lines.push(format!("  {}: {state}", task.id));
    }
    lines.join("\n")
}

/// Admit a CloseControl command before reading `--tasks` / `--plan` or
/// stamping book metadata (matching `fa_journal::close_run::admit`).
/// Previews (`--dry-run`) permit `requires_dry_run` tokens; committing routes
/// enforce `admit_direct_write` via `admit_class`.
fn admit_close_control(
    book: &fa::Book,
    principal: fgdb_types::VId,
    capability: &fa::Capability,
    preview: bool,
) -> Result<(), Fail> {
    let intent = fa_policy::Intent {
        principal,
        trunk: true,
        op: fa_policy::Op::Close,
        book: book.context().book_id,
        legs: &[],
    };
    let permission =
        fa_policy::admit_read(capability, principal, book.context().book_id).and_then(|()| {
            if preview {
                fa_policy::admit_preparation(
                    capability,
                    &intent,
                    &fa_policy::Reach::whole_book(true),
                    None,
                    Some(fa_model::EntryClass::CLOSE_CONTROL),
                )
            } else {
                fa_policy::admit_class(capability, &intent, fa_model::EntryClass::CLOSE_CONTROL)
            }
        });
    permission.map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.admit_current(capability)??;
    Ok(())
}

pub(super) fn start(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(
        args,
        &[
            "--run",
            "--period",
            "--tasks",
            "--description",
            "--as-known-at",
        ],
        &[],
    )?;
    let name = required(args, "--run")?;
    let period = required(args, "--period")?;
    let input = required(args, "--tasks")?;
    let principal = ctx.principal(args);
    let at = known_at(args)?;
    let ops: &[&str] = if at.is_some() {
        &["read", "close", "produce"]
    } else {
        &["read", "close"]
    };
    let capability = ctx.capability(args, ops)?;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_close_control(book, principal, &capability, false)?;
        if let Some(at) = at {
            fa_policy::require(
                &capability,
                fa_policy::Op::Produce,
                "preparing close tasks at a selected recorded prefix",
            )
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            book.read_scope(principal, &capability)??
                .admit_whole_book(Some(at))??;
            if at.0 == 0 || book.is_future_recorded_seq(&capability, at)?? {
                return Err(usage(
                    "--as-known-at must name an already recorded sequence",
                    EXAMPLE,
                ));
            }
        }
        Ok(())
    })?;
    if let Some(at) = at {
        ctx.out.at_prefix(&book, at);
    }
    let text = task_input(&ctx.files, input)?;
    let checklist = checklist(&text)?;
    let description = args
        .flag("--description")
        .unwrap_or("start reviewed close run");
    let view = match checklist {
        CloseChecklist::Explicit(inputs) => {
            let mut drafts = BTreeSet::new();
            let mut discover_banks = false;
            for task in &inputs {
                match &task.action {
                    TaskAction::Draft(draft) if !drafts.insert(draft.as_str()) => {
                        return Err(usage(
                            format!("close tasks name draft {draft} more than once"),
                            EXAMPLE,
                        ));
                    }
                    TaskAction::DiscoverBankCoverage => {
                        if discover_banks {
                            return Err(usage("select automatic bank coverage only once", EXAMPLE));
                        }
                        discover_banks = true;
                    }
                    _ => {}
                }
            }
            let reads_prefix = !drafts.is_empty() || discover_banks;
            if at.is_some() != reads_prefix {
                return Err(usage(
                    "use --as-known-at for named draft tasks or automatic bank coverage; select a sequence after staging any named drafts",
                    EXAMPLE,
                ));
            }
            if inputs.len() > fa_model::limits::MAX_CLOSE_RUN_TASKS {
                return Err(usage(
                    format!(
                        "a close run accepts at most {} tasks",
                        fa_model::limits::MAX_CLOSE_RUN_TASKS
                    ),
                    EXAMPLE,
                ));
            }
            // Resolve the one complete inventory before rehearsing or retaining any
            // draft review. Store only the exact selected OIDs in the native graph.
            let mut bank_coverage = if discover_banks {
                let coverage =
                    book.discover_bank_instrument_coverage(period, at, &capability)??;
                Some(ReviewedCloseAction::VerifyBankInstrumentCoverage {
                    manifest_oids: coverage.manifest_oids().to_vec(),
                })
            } else {
                None
            };
            let mut tasks = Vec::with_capacity(inputs.len());
            let mut certificates = Vec::new();
            for input in inputs {
                let action = match input.action {
                    TaskAction::Reviewed(action) => action,
                    TaskAction::DiscoverBankCoverage => bank_coverage.take().ok_or_else(|| {
                        Fail::Internal("resolved automatic bank coverage is missing".into())
                    })?,
                    TaskAction::Draft(draft) => {
                        let certified = book.certify_draft_diff_at(
                            principal,
                            &capability,
                            &draft,
                            period,
                            at,
                        )??;
                        if certified.report.entries.is_empty() {
                            return Err(usage(
                                format!("draft {draft} has no staged entries at that sequence"),
                                EXAMPLE,
                            ));
                        }
                        let digest = *certified.certificate.digest();
                        certificates.push(certified.certificate);
                        ReviewedCloseAction::DraftCertificate(digest)
                    }
                };
                tasks.push(ReviewedCloseTask {
                    id: input.id,
                    depends_on: input.depends_on,
                    action,
                });
            }
            if !certificates.is_empty() {
                book.preflight_close_run(
                    &capability,
                    name,
                    period,
                    tasks.clone(),
                    description,
                    &certificates,
                )??;
                for certificate in certificates {
                    book.retain_draft_diff(principal, &capability, &certificate)??;
                }
            }
            book.start_close_run(capability, name, period, tasks, description)??
        }
        CloseChecklist::StatementPackage {
            audience,
            transition,
            options,
        } => {
            if at.is_some() {
                return Err(usage(
                    "use --as-known-at for named draft tasks or automatic bank coverage; select a sequence after staging any named drafts",
                    EXAMPLE,
                ));
            }
            book.start_statement_package_close_with_options(
                capability,
                name,
                period,
                audience,
                transition,
                description,
                options,
            )??
        }
    };
    ctx.out.at_book(&book)?;
    ctx.out.effective(format!("period:{}", view.body.period));
    ctx.out.event(
        "close_run",
        vec![("run", view_json(&view))],
        &summary(&view),
    );
    Ok(())
}

pub(super) fn status(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(args, &["--run", "--package-audience", "--digest"], &[])?;
    let name = required(args, "--run")?;
    let audience =
        args.flag("--package-audience")
            .map(|name| {
                fa_journal::IssuedTo::parse(name).ok_or_else(|| usage(
            "the package audience must be a registered statement issuance audience",
            "fa close status --run december --package-audience auditor [--digest <hex>]",
        ))
            })
            .transpose()?;
    let expected = args
        .flag("--digest")
        .map(|value| parse_digest(value, "--digest"))
        .transpose()?;
    if expected.is_some() && audience.is_none() {
        return Err(usage(
            "--digest requires --package-audience",
            "fa close status --run december --package-audience auditor --digest <hex>",
        ));
    }
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        crate::rea::admit_read(book, principal, &capability)
    })?;
    if let Some(audience) = audience {
        let package =
            book.completed_close_statements(name, audience, expected.as_ref(), &capability)??;
        let members = package
            .statements
            .iter()
            .map(|member| {
                let checkpoint = &member.checkpoint;
                let record = checkpoint.issuance();
                let issuance = &record.issuance;
                let output = member
                    .report
                    .canonical_bytes()
                    .map_err(|e| Fail::Internal(e.to_string()))?;
                Ok(obj(vec![
                    ("output_format", s(member.output_format())),
                    ("output_digest", s(hex(&member.output_digest))),
                    ("output_bytes", s(hex(&output))),
                    ("ordinal", Json::Int(i128::from(issuance.ordinal))),
                    ("issuance", s(format!("{:032x}", record.vid.0))),
                    (
                        "control_entry",
                        s(format!("{:032x}", record.control_entry.0)),
                    ),
                    ("issued_at", Json::Int(i128::from(record.recorded_at.0))),
                    ("definition", s(&issuance.definition_name)),
                    (
                        "version",
                        Json::Int(i128::from(issuance.definition_version)),
                    ),
                    ("definition_digest", s(hex(&issuance.definition_digest))),
                    ("certificate", s(hex(&issuance.certificate))),
                    (
                        "certified_at",
                        Json::Int(i128::from(issuance.certified_at.0)),
                    ),
                    ("source_digest", s(hex(checkpoint.source_digest()))),
                    (
                        "transmittal_document",
                        issuance
                            .document
                            .as_ref()
                            .map_or(Json::Null, |oid| s(hex(&oid.0))),
                    ),
                ]))
            })
            .collect::<Result<Vec<_>, Fail>>()?;
        for member in &package.statements {
            ctx.out.at_prefix(&book, member.report.known_at());
            ctx.out.time_selection(member.time_selection.as_ref());
            let digest = hex(&member.checkpoint.issuance().issuance.certificate);
            match &member.report {
                fa::CompletedCloseReport::Native(fa::ReportOutput::Statement(report)) => {
                    crate::cli::render_statement(
                        &ctx.out,
                        &book,
                        &capability,
                        report,
                        Some(&digest),
                    )?
                }
                fa::CompletedCloseReport::Native(fa::ReportOutput::FunctionalStatement(report)) => {
                    crate::cli::render_functional_statement(
                        &ctx.out,
                        &book,
                        &capability,
                        report,
                        Some(&digest),
                    )?
                }
                fa::CompletedCloseReport::Native(fa::ReportOutput::CustomStatement(report)) => {
                    let periods = report
                        .statement
                        .columns
                        .iter()
                        .flat_map(|column| column.periods.iter().cloned())
                        .collect::<Vec<_>>();
                    ctx.out.effective(crate::cli::periods_selector(&periods));
                    crate::custom_statement::render(&ctx.out, &book, report, Some(&digest))?
                }
                fa::CompletedCloseReport::CashFlow(report) => {
                    ctx.out.effective(format!(
                        "{}..={}",
                        report.source().effective_from().render(),
                        report.source().effective_through().render()
                    ));
                    crate::cli::render_cash_flow(&ctx.out, &book, report, Some(&digest))?
                }
                fa::CompletedCloseReport::PolicyCashFlow(report) => {
                    let src = report.report().source();
                    ctx.out.effective(format!(
                        "{}..={}",
                        src.effective_from().render(),
                        src.effective_through().render()
                    ));
                    crate::cli::render_policy_cash_flow(&ctx.out, &book, report, Some(&digest))?
                }
                fa::CompletedCloseReport::SplitCashFlow(report) => {
                    ctx.out.effective(format!(
                        "{}..={}",
                        report.source().effective_from().render(),
                        report.source().effective_through().render()
                    ));
                    crate::cli::render_split_cash_flow(&ctx.out, &book, report, Some(&digest))?
                }
                fa::CompletedCloseReport::IndirectCashFlow(report) => {
                    let src = report.cash().source();
                    ctx.out.effective(format!(
                        "{}..={}",
                        src.effective_from().render(),
                        src.effective_through().render()
                    ));
                    crate::cli::render_indirect_cash_flow(&ctx.out, &book, report, Some(&digest))?
                }
                fa::CompletedCloseReport::EquityRollForward { report, .. } => {
                    ctx.out.effective(format!(
                        "{}..={}",
                        report.statement.effective_from.render(),
                        report.statement.effective_through.render()
                    ));
                    crate::cli::render_equity_roll_forward(&ctx.out, &book, report, Some(&digest))?
                }
                fa::CompletedCloseReport::Native(_) => {
                    return Err(Fail::Internal(
                        "verified statement package contains a different report family".into(),
                    ));
                }
            }
        }
        ctx.out.at_prefix(&book, package.completed_at);
        ctx.out.time_selection(None);
        ctx.out
            .effective(format!("period:{}", package.run.body.period));
        ctx.out.event(
            "completed_close_statements",
            vec![
                ("run", view_json(&package.run)),
                ("audience", s(audience.name())),
                (
                    "completed_at",
                    Json::Int(i128::from(package.completed_at.0)),
                ),
                ("digest", s(hex(&package.digest))),
                ("statements", Json::Arr(members)),
            ],
            &format!(
                "{} issued statements for {} through sequence {}. Package {}",
                package.statements.len(),
                audience.name(),
                package.completed_at.0,
                hex(&package.digest)
            ),
        );
        return Ok(());
    }
    let view = book
        .close_run_status(name, &capability)??
        .ok_or_else(|| usage(format!("close run {name} does not exist"), EXAMPLE))?;
    ctx.out.at_book(&book)?;
    ctx.out.effective(format!("period:{}", view.body.period));
    ctx.out.event(
        "close_run",
        vec![("run", view_json(&view))],
        &summary(&view),
    );
    Ok(())
}

const RUN_EXAMPLE: &str = "fa close run --run december --as controller --yes";

enum CloseRunTransitionInput<'a> {
    Prepare {
        task: &'a str,
        key: &'a str,
        reason: &'a str,
    },
    Apply {
        task: &'a str,
        path: &'a str,
        approvals: Vec<fgdb_types::VId>,
    },
}

pub(super) struct CloseRunArguments<'a> {
    name: &'a str,
    transition: Option<CloseRunTransitionInput<'a>>,
    rehearsal: Option<[u8; 32]>,
}

fn close_rehearsal_reference(value: Option<&str>) -> Result<Option<[u8; 32]>, Fail> {
    value
        .map(|value| parse_digest(value.strip_prefix("C:").unwrap_or(value), "--rehearsal"))
        .transpose()
}

pub(super) fn close_run_arguments(args: &Args) -> Result<CloseRunArguments<'_>, Fail> {
    super::close_subcommand(args)?;
    options(
        args,
        &[
            "--run",
            "--task",
            "--key",
            "--reason",
            "--description",
            "--plan",
            "--plan-out",
            "--approval",
            "--rehearsal",
        ],
        &[],
    )?;
    let name = required(args, "--run")?;
    let reviewing = args.flag("--key").is_some() || args.flag("--reason").is_some();
    let plan = args.flag("--plan");
    let approvals = args.flag_all("--approval");
    let consuming = plan.is_some();
    if args
        .flag("--plan-out")
        .is_some_and(|path| path.is_empty() || path == "-")
    {
        return Err(usage(
            "--plan-out names a new file; omit it to receive complete inline plan bytes",
            RUN_EXAMPLE,
        ));
    }
    if consuming
        && (reviewing || args.flag("--plan-out").is_some() || args.flag("--description").is_some())
    {
        return Err(usage(
            "the supplied period plan already binds its key, reason and description",
            "use --task <period-task> --plan <file> [--approval <vid>]... --yes",
        ));
    }
    if !consuming && !approvals.is_empty() {
        return Err(usage(
            "--approval requires the reviewed --plan",
            RUN_EXAMPLE,
        ));
    }
    if !reviewing
        && !consuming
        && (args.flag("--task").is_some() || args.flag("--plan-out").is_some())
    {
        return Err(usage(
            "a period task selection needs --key and --reason, or --plan",
            RUN_EXAMPLE,
        ));
    }
    let transition = if let Some(path) = plan {
        Some(CloseRunTransitionInput::Apply {
            task: required(args, "--task")?,
            path,
            approvals: approvals
                .iter()
                .map(|value| parse_vid(value, "--approval"))
                .collect::<Result<_, _>>()?,
        })
    } else if reviewing {
        Some(CloseRunTransitionInput::Prepare {
            task: required(args, "--task")?,
            key: required(args, "--key")?,
            reason: required(args, "--reason")?,
        })
    } else {
        None
    };
    Ok(CloseRunArguments {
        name,
        transition,
        rehearsal: close_rehearsal_reference(args.flag("--rehearsal"))?,
    })
}

/// Execute the ready graph, retaining every successful native task receipt.
/// A requested period plan is prepared only after its dependencies finish;
/// --plan-out therefore does not turn this command into a read-only preview.
pub(super) fn execute(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let CloseRunArguments {
        name,
        transition,
        rehearsal,
    } = close_run_arguments(args)?;
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "close", "approve"])?;
    let mut decoded_apply_plan = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_close_control(book, principal, &capability, false)?;
        if let Some(CloseRunTransitionInput::Apply { path, .. }) = &transition {
            let bytes = read_plan_bytes(&ctx.files, path, b"fa:period-plan", "close period task")?;
            let plan = fa_journal::TransitionPlan::decode(&bytes).map_err(|error| {
                usage(
                    format!("invalid period plan: {error}"),
                    "prepare the ready period task with close step --dry-run",
                )
            })?;
            decoded_apply_plan = Some(plan);
        }
        Ok(())
    })?;
    let description = args
        .flag("--description")
        .unwrap_or("execute reviewed close run");
    let transition = match transition {
        Some(CloseRunTransitionInput::Apply {
            task, approvals, ..
        }) => {
            let plan = decoded_apply_plan
                .ok_or_else(|| Fail::Internal("period plan missing after admission".into()))?;
            let digest = book.plan_digest(&plan)??;
            let approvals = approvals
                .into_iter()
                .map(|approval_vid| ApprovalRef {
                    approval_vid,
                    approved_digest: digest,
                })
                .collect();
            Some(CloseRunTransition::Reviewed {
                task: task.into(),
                plan: Box::new(plan),
                approvals,
            })
        }
        Some(CloseRunTransitionInput::Prepare { task, key, reason }) => {
            let view = book
                .close_run_status(name, &capability)??
                .ok_or_else(|| usage(format!("close run {name} does not exist"), RUN_EXAMPLE))?;
            let to = transition_for_task(&view, task)?;
            Some(CloseRunTransition::Review {
                task: task.into(),
                reason_code: transition_reason(reason, to)?,
                idempotency_key: key.as_bytes().to_vec(),
            })
        }
        None => None,
    };
    let rehearsal = rehearsal
        .map(|digest| {
            let artifact = book.read_report_artifact(principal, &capability, &digest)??;
            fa::CloseRunRehearsalCertificate::decode(&artifact.canonical_bytes()?)
                .map_err(Fail::Refusal)
        })
        .transpose()?;
    let rehearsal_digest = rehearsal
        .as_ref()
        .map_or(Json::Null, |certificate| s(hex(certificate.digest())));
    let execution = if let Some(certificate) = &rehearsal {
        book.execute_reviewed_close_run(name, capability, description, certificate, transition)??
    } else {
        book.execute_close_run(name, capability, description, transition)??
    };
    ctx.out.at_book(&book)?;
    ctx.out
        .effective(format!("period:{}", execution.run.body.period));
    let (state, pending) = match &execution.stop {
        None => ("complete", Json::Null),
        Some(CloseRunStop::TransitionRequired { task, .. }) => ("transition-required", s(task)),
        Some(CloseRunStop::TransitionReview { task, .. }) => ("transition-review", s(task)),
        Some(CloseRunStop::Refused { task, .. }) => ("refused", s(task)),
    };
    let completed = execution
        .completed
        .iter()
        .map(|recorded| {
            obj(vec![
                ("task", s(&recorded.task)),
                ("receipt", receipt_json(&recorded.receipt)),
            ])
        })
        .collect();
    let fields = vec![
        ("run", view_json(&execution.run)),
        ("state", s(state)),
        ("completed", Json::Arr(completed)),
        ("pending_task", pending),
        ("rehearsal", rehearsal_digest),
    ];
    if let Some(CloseRunStop::Refused { refusal, .. }) = &execution.stop {
        // A nonzero refusal carries durable partial progress, never a success
        // claim for the whole run and never a rollback claim for earlier tasks.
        return Err(Fail::RefusalDetail(Box::new((
            refusal.clone(),
            obj(fields),
        ))));
    }
    let mut human = summary(&execution.run);
    let resume_review = if rehearsal.is_some() {
        if matches!(
            &execution.stop,
            Some(CloseRunStop::TransitionRequired { .. } | CloseRunStop::TransitionReview { .. })
        ) {
            human.push_str(&format!("\nReview the remaining state with fa close dry-run --run {name} --certify. Use its fresh digest with --rehearsal when resuming; completed task receipts are retained."));
        }
        " --rehearsal C:<fresh-digest>"
    } else {
        ""
    };
    if let Some(CloseRunStop::TransitionRequired { task, .. }) = &execution.stop {
        human.push_str(&format!("\nReview the ready period task: fa close step --run {name} --task {task} --key <key> --reason <registered-reason> --dry-run --plan-out <file>. Then resume with close run --run {name}{resume_review} --task {task} --plan <file> --yes and any required independent approvals."));
    }
    ctx.out.event("close_run_progress", fields, &human);
    if let Some(CloseRunStop::TransitionReview {
        task,
        plan,
        proposal_digest,
    }) = execution.stop
    {
        let bytes = plan
            .encode()
            .map_err(|error| Fail::Internal(error.to_string()))?;
        if let Some(path) = args.flag("--plan-out") {
            write_post_plan(&ctx.files, path, &bytes)?;
        }
        ctx.out.event("close_task_planned", vec![
            ("run", s(name)), ("task", s(&task)), ("period", s(&plan.period_code)),
            ("from", s(plan.from.name())), ("to", s(plan.to.name())),
            ("proposal_digest", s(hex(&proposal_digest))), ("bytes", s(hex(&bytes))),
            ("file", args.flag("--plan-out").map_or(Json::Null, s)),
        ], &format!("close {name}/{task}: {} → {}; review proposal {}, then resume with close run --run {name}{resume_review} --task {task} --plan <file> --yes using these unchanged plan bytes and the transition's required approvals", plan.from.name(), plan.to.name(), hex(&proposal_digest)));
    }
    Ok(())
}

fn transition_for_task(view: &CloseRunView, task: &str) -> Result<PeriodTransition, Fail> {
    match view
        .body
        .tasks
        .iter()
        .find(|definition| definition.id == task)
        .map(|definition| &definition.action)
    {
        Some(CloseTaskBodyAction::PeriodTransition { to: 2 }) => Ok(PeriodTransition::SoftClose),
        Some(CloseTaskBodyAction::PeriodTransition { to: 3 }) => Ok(PeriodTransition::Close),
        Some(CloseTaskBodyAction::PeriodTransition { to: 4 }) => Ok(PeriodTransition::Lock),
        _ => Err(usage(
            "only a period-transition task takes a native plan",
            "inspect close status; a draft task already binds its retained rehearsal certificate",
        )),
    }
}

fn transition_reason(text: &str, transition: PeriodTransition) -> Result<u16, Fail> {
    let reasons = fa_registry::reason_codes::ReasonCodes::embedded()
        .map_err(|error| Fail::Internal(error.to_string()))?;
    let scope = fa_journal::period::reason_scope(transition);
    text.parse::<u16>()
        .ok()
        .or_else(|| {
            reasons
                .rows
                .iter()
                .find(|reason| reason.scope == scope && reason.name == text)
                .map(|reason| reason.code)
        })
        .ok_or_else(|| {
            usage(
                format!("unregistered {scope} reason {text}"),
                reasons.listing(scope),
            )
        })
}

pub(super) struct CloseStepArguments<'a> {
    name: &'a str,
    task: &'a str,
    preview: Option<(&'a str, &'a str)>,
    /// Why this close goes ahead without its scheduled reversals.
    accept_waiting: Option<&'a str>,
    plan: Option<&'a str>,
    approvals: Vec<fgdb_types::VId>,
    rehearsal: Option<[u8; 32]>,
}

/// Parse the arguments before the daemon can publish TimeEvidence.
pub(super) fn close_step_arguments(args: &Args) -> Result<CloseStepArguments<'_>, Fail> {
    super::close_subcommand(args)?;
    options(
        args,
        &[
            "--run",
            "--task",
            "--key",
            "--reason",
            "--description",
            "--plan",
            "--plan-out",
            "--approval",
            "--rehearsal",
            "--accept-waiting",
        ],
        &["--dry-run"],
    )?;
    let name = required(args, "--run")?;
    let task = required(args, "--task")?;
    let accept_waiting = crate::cli::accept_waiting(args)?;
    let preview = args.switch("--dry-run") || args.flag("--plan-out").is_some();
    let plan = args.flag("--plan");
    let approvals = args.flag_all("--approval");
    let rehearsal = args.flag("--rehearsal");
    if preview && (plan.is_some() || !approvals.is_empty() || rehearsal.is_some()) {
        return Err(usage(
            "a close task preview cannot consume a plan, approvals or combined review",
            "prepare the period task first, then execute its exact plan",
        ));
    }
    if plan.is_some()
        && (args.flag("--key").is_some()
            || args.flag("--reason").is_some()
            || args.flag("--description").is_some())
    {
        return Err(usage(
            "the plan already binds its key, reason and description",
            "pass --plan <file> and the approvals of its proposal_digest",
        ));
    }
    if accept_waiting.is_some() && !preview {
        return Err(usage(
            "--accept-waiting belongs to the plan of a soft-close or close task",
            "fa close step --run <name> --task <id> --dry-run --key <key> --reason <reason> --accept-waiting <why>",
        ));
    }
    if !preview && plan.is_none() {
        if args.flag("--key").is_some() || args.flag("--reason").is_some() {
            return Err(usage(
                "only a period task accepts a new key and reason",
                "execute --run <name> --task <id> --yes; period tasks require --plan",
            ));
        }
        if !approvals.is_empty() {
            return Err(usage(
                "draft and verification tasks accept no extra approval references",
                "new approval flags apply only to a period task's --plan",
            ));
        }
    }
    let preview = if preview {
        Some((required(args, "--key")?, required(args, "--reason")?))
    } else {
        None
    };
    let approvals = approvals
        .iter()
        .map(|value| parse_vid(value, "--approval"))
        .collect::<Result<_, _>>()?;
    let rehearsal = close_rehearsal_reference(rehearsal)?;
    Ok(CloseStepArguments {
        name,
        task,
        preview,
        accept_waiting,
        plan,
        approvals,
        rehearsal,
    })
}

pub(super) fn step(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let CloseStepArguments {
        name,
        task,
        preview,
        accept_waiting,
        plan,
        approvals,
        rehearsal,
    } = close_step_arguments(args)?;
    let mut principal = ctx.principal(args);
    let ops: &[&str] = if preview.is_some() || plan.is_some() {
        &["read", "close"]
    } else {
        &["read", "close", "approve"]
    };
    let mut capability = ctx.capability(args, ops)?;
    let embedded_system_step = ctx.authority().is_none()
        && !ctx.routed_through_daemon()
        && args.flag("--as") == Some("system")
        && rehearsal.is_some();
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_close_control(book, principal, &capability, preview.is_some())
    })?;
    let description = args
        .flag("--description")
        .unwrap_or("execute reviewed close task");
    if let Some((key, reason_text)) = preview {
        let view = book
            .close_run_status(name, &capability)??
            .ok_or_else(|| usage(format!("close run {name} does not exist"), EXAMPLE))?;
        let transition = match view
            .body
            .tasks
            .iter()
            .find(|definition| definition.id == task)
            .map(|definition| &definition.action)
        {
            Some(CloseTaskBodyAction::PeriodTransition { to: 2 }) => PeriodTransition::SoftClose,
            Some(CloseTaskBodyAction::PeriodTransition { to: 3 }) => PeriodTransition::Close,
            Some(CloseTaskBodyAction::PeriodTransition { to: 4 }) => PeriodTransition::Lock,
            _ => {
                return Err(usage(
                    "only a period-transition task takes a native plan",
                    "use close dry-run --run <name> to rehearse drafts and year-end or bank verification tasks",
                ));
            }
        };
        let reasons = fa_registry::reason_codes::ReasonCodes::embedded()
            .map_err(|error| Fail::Internal(error.to_string()))?;
        let scope = fa_journal::period::reason_scope(transition);
        let reason = reason_text
            .parse::<u16>()
            .ok()
            .or_else(|| {
                reasons
                    .rows
                    .iter()
                    .find(|reason| reason.scope == scope && reason.name == reason_text)
                    .map(|reason| reason.code)
            })
            .ok_or_else(|| {
                usage(
                    format!("unregistered {scope} reason {reason_text}"),
                    reasons.listing(scope),
                )
            })?;
        // The plan carries the acceptance, so its approvers bind it too
        // (fa-r8zg.33).
        let note = book.admit_close_over_reversals(
            &view.body.period,
            transition,
            &capability,
            accept_waiting,
        )??;
        let description = match &note {
            Some(note) => format!("{description}; {note}"),
            None => description.to_owned(),
        };
        if description.len() > fa_model::limits::MAX_DESCRIPTION_BYTES {
            return Err(usage(
                format!(
                    "the description and the --accept-waiting note exceed {} bytes together",
                    fa_model::limits::MAX_DESCRIPTION_BYTES
                ),
                "shorten --description or --accept-waiting",
            ));
        }
        let plan = book.plan_close_task_transition(
            name,
            task,
            &capability,
            reason,
            key.as_bytes(),
            &description,
        )??;
        let digest = book.plan_digest(&plan)??;
        let bytes = plan
            .encode()
            .map_err(|error| Fail::Internal(error.to_string()))?;
        if let Some(path) = args.flag("--plan-out") {
            write_post_plan(&ctx.files, path, &bytes)?;
        }
        ctx.out.at_book(&book)?;
        ctx.out.effective(format!("period:{}", plan.period_code));
        ctx.out.event("close_task_planned", vec![
            ("run", s(name)), ("task", s(task)), ("period", s(&plan.period_code)),
            ("from", s(plan.from.name())), ("to", s(plan.to.name())),
            ("proposal_digest", s(hex(&digest))), ("bytes", s(hex(&bytes))),
            ("file", args.flag("--plan-out").map_or(Json::Null, s)),
        ], &format!("close {name}/{task}: {} → {}; review proposal {}, then execute these unchanged plan bytes with the transition's required approvals", plan.from.name(), plan.to.name(), hex(&digest)));
        return Ok(());
    }
    // The embedded owner can invoke the book's existing System recurring
    // admission for this exact reviewed task. A client's bound authority is
    // never converted to System, and this grants no other task effects.
    if embedded_system_step {
        let view = book
            .close_run_status(name, &capability)??
            .ok_or_else(|| usage(format!("close run {name} does not exist"), EXAMPLE))?;
        if view.body.tasks.iter().any(|body| {
            body.id == task && matches!(body.action, CloseTaskBodyAction::PostRecurring(_))
        }) {
            principal = fa_journal::rows::system_principal(book.context().book_id);
            let mut ops = vec![
                fa_policy::Op::Read,
                fa_policy::Op::Close,
                fa_policy::Op::Post,
            ];
            // The recurring task replays the whole review, including bank
            // checkpoints when the embedded operator explicitly granted access.
            if capability.holds(fa_policy::Op::Reconcile) {
                ops.push(fa_policy::Op::Reconcile);
            }
            capability =
                fa_policy::Capability::new(principal, fa_policy::Profile::System, &ops, principal)
                    .map_err(|error| Fail::Internal(error.to_string()))?;
        }
    }
    let plan = plan
        .map(|path| {
            let bytes = read_plan_bytes(&ctx.files, path, b"fa:period-plan", "close period task")?;
            fa_journal::TransitionPlan::decode(&bytes).map_err(|error| {
                usage(
                    format!("invalid period plan: {error}"),
                    "prepare with close step --dry-run --plan-out <file>",
                )
            })
        })
        .transpose()?;
    let approvals = if let Some(plan) = &plan {
        let transition = match plan.to {
            fa_time::PeriodState::SoftClosed => Some(PeriodTransition::SoftClose),
            fa_time::PeriodState::Closed => Some(PeriodTransition::Close),
            _ => None,
        };
        if let Some(transition) = transition {
            book.admit_planned_close(plan, transition, &capability)??;
        }
        let digest = book.plan_digest(plan)??;
        approvals
            .into_iter()
            .map(|approval_vid| ApprovalRef {
                approval_vid,
                approved_digest: digest,
            })
            .collect()
    } else {
        Vec::new()
    };
    let rehearsal = rehearsal
        .map(|digest| {
            let artifact = book.read_report_artifact(principal, &capability, &digest)??;
            fa::CloseRunRehearsalCertificate::decode(&artifact.canonical_bytes()?)
                .map_err(Fail::Refusal)
        })
        .transpose()?;
    let recorded = if let Some(rehearsal) = &rehearsal {
        book.execute_reviewed_close_task(
            name,
            task,
            capability,
            description,
            rehearsal,
            plan,
            approvals,
        )??
    } else {
        book.execute_close_task(name, task, capability, description, plan, approvals)??
    };
    ctx.out.at_book(&book)?;
    ctx.out
        .effective(format!("period:{}", recorded.run.body.period));
    ctx.out.event(
        "close_task_recorded",
        vec![
            ("run", view_json(&recorded.run)),
            ("task", s(&recorded.task)),
            ("receipt", receipt_json(&recorded.receipt)),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
        ],
        &format!(
            "{}\n{} task {} at sequence {}",
            summary(&recorded.run),
            if recorded.already_recorded {
                "already completed"
            } else {
                "completed"
            },
            recorded.task,
            recorded.receipt.recorded_at.0
        ),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task_definition(text: &str) -> Result<Vec<TaskInput>, Fail> {
        match checklist(text)? {
            CloseChecklist::Explicit(tasks) => Ok(tasks),
            _ => panic!("expected explicit tasks"),
        }
    }

    #[test]
    fn explicit_close_checklists_accept_128_tasks_and_refuse_more_before_resolution() {
        let input = |count| {
            let tasks: Vec<_> = (0..count)
                .map(|index| {
                    format!(
                        r#"{{"id":"t{index:03}","require_current_statement_issuance":{}}}"#,
                        index + 1,
                    )
                })
                .collect();
            format!("[{}]", tasks.join(","))
        };
        for count in [127, 128] {
            let tasks = task_definition(&input(count))
                .unwrap_or_else(|_| panic!("valid {count}-task checklist"));
            assert_eq!(tasks.len(), count);
        }
        for count in [0, 129] {
            let Err(Fail::Usage(refusal)) = task_definition(&input(count)) else {
                panic!("invalid {count}-task checklist must fail before source resolution");
            };
            assert!(refusal.message.contains("max_close_run_tasks=128"));
            assert!(refusal.message.contains(&format!("received {count}")));
        }
    }

    #[test]
    fn statement_package_requires_an_audience_and_one_terminal_transition() {
        assert!(matches!(
            checklist(r#"{"statement_package":"auditor","transition":"lock"}"#),
            Ok(CloseChecklist::StatementPackage {
                audience: fa_journal::IssuedTo::Auditor,
                transition: PeriodTransition::Lock,
                options: fa::StatementPackageOptions {
                    include_active_definitions: false,
                    include_cash_flow: false,
                    include_equity_roll_forward: fa::EquityRollForwardInclusion::Exclude,
                },
            })
        ));
        assert!(matches!(
            checklist(
                r#"{"statement_package":"auditor","transition":"lock","include_active_definitions":true}"#
            ),
            Ok(CloseChecklist::StatementPackage {
                audience: fa_journal::IssuedTo::Auditor,
                transition: PeriodTransition::Lock,
                options: fa::StatementPackageOptions {
                    include_active_definitions: true,
                    include_cash_flow: false,
                    include_equity_roll_forward: fa::EquityRollForwardInclusion::Exclude,
                },
            })
        ));
        assert!(matches!(
            checklist(r#"{"statement_package":"auditor","transition":"close","complete":true}"#),
            Ok(CloseChecklist::StatementPackage {
                audience: fa_journal::IssuedTo::Auditor,
                transition: PeriodTransition::Close,
                options: fa::StatementPackageOptions {
                    include_active_definitions: true,
                    include_cash_flow: true,
                    include_equity_roll_forward: fa::EquityRollForwardInclusion::IfApplicable,
                },
            })
        ));
        assert!(matches!(
            checklist(
                r#"{"statement_package":"auditor","transition":"close","include_cash_flow":true,"include_equity_roll_forward":true}"#
            ),
            Ok(CloseChecklist::StatementPackage {
                audience: fa_journal::IssuedTo::Auditor,
                transition: PeriodTransition::Close,
                options: fa::StatementPackageOptions {
                    include_active_definitions: false,
                    include_cash_flow: true,
                    include_equity_roll_forward: fa::EquityRollForwardInclusion::Require,
                },
            })
        ));
        for text in [
            r#"{"statement_package":"auditor"}"#,
            r#"{"statement_package":"unknown","transition":"close"}"#,
            r#"{"statement_package":"auditor","transition":"open"}"#,
            r#"{"statement_package":"auditor","transition":"close","skip":"income-statement"}"#,
            r#"{"statement_package":"auditor","transition":"close","include_active_definitions":"true"}"#,
            r#"{"statement_package":"auditor","transition":"close","include_active_definitions":null}"#,
            r#"{"statement_package":"auditor","transition":"close","include_active_definitions":1}"#,
            r#"{"statement_package":"auditor","transition":"close","include_cash_flow":"yes"}"#,
            r#"{"statement_package":"auditor","transition":"close","include_equity_roll_forward":"always"}"#,
            r#"{"statement_package":"auditor","transition":"close","complete":"true"}"#,
            r#"{"statement_package":"auditor","transition":"close","complete":true,"include_cash_flow":false}"#,
            r#"{"statement_package":"auditor","transition":"close","complete":true,"include_equity_roll_forward":false}"#,
            r#"{"statement_package":"auditor","transition":"close","complete":true,"include_active_definitions":false}"#,
        ] {
            assert!(checklist(text).is_err(), "should fail: {text}");
        }
    }

    #[test]
    fn close_task_input_refuses_ambiguous_or_unimplemented_actions() {
        for text in [
            "{}",
            "[false]",
            r#"[{"id":"x","transition":"depreciate"}]"#,
            r#"[{"id":"x","transition":"close","certificate":"C:00"}]"#,
            r#"[{"id":"x","transition":"close","depends_on":"y"}]"#,
            r#"[{"id":"x","transition":"close","done":true}]"#,
            r#"[{"id":"x","verify_bank_reconciliation":"D:00"}]"#,
            r#"[{"id":"x","verify_bank_reconciliation":42}]"#,
            r#"[{"id":"x","verify_bank_reconciliation":null}]"#,
            r#"[{"id":"x","verify_bank_reconciliation":"D:00","transition":"close"}]"#,
            r#"[{"id":"x","verify_bank_reconciliation":"D:00","verify_year_end_close":2026}]"#,
            r#"[{"id":"x","verify_bank_instrument_coverage":null}]"#,
            r#"[{"id":"x","verify_bank_instrument_coverage":false}]"#,
            r#"[{"id":"x","verify_bank_instrument_coverage":"D:00"}]"#,
            r#"[{"id":"x","verify_bank_instrument_coverage":[false]}]"#,
            r#"[{"id":"x","verify_bank_instrument_coverage":["D:00"]}]"#,
            r#"[{"id":"x","verify_bank_instrument_coverage":[],"transition":"close"}]"#,
            r#"[{"id":"x","verify_bank_instrument_coverage":[],"verify_bank_reconciliation":"D:00"}]"#,
            r#"[{"id":"x","post_recurring":0}]"#,
            r#"[{"id":"x","post_recurring":-1}]"#,
            r#"[{"id":"x","post_recurring":"12"}]"#,
            r#"[{"id":"x","post_recurring":12,"transition":"close"}]"#,
        ] {
            assert!(task_definition(text).is_err(), "{text}");
        }
        let tasks = match task_definition(
            r#"[{"id":"lock","depends_on":["accruals"],"transition":"lock"}]"#,
        ) {
            Ok(tasks) => tasks,
            Err(_) => panic!("a lock task depending on accruals parses"),
        };
        assert_eq!(tasks[0].depends_on, ["accruals"]);
        assert_eq!(
            tasks[0].action,
            TaskAction::Reviewed(ReviewedCloseAction::PeriodTransition(
                PeriodTransition::Lock
            ))
        );
    }

    #[test]
    fn recurring_close_task_selects_the_exact_recorded_prefix() {
        let tasks =
            task_definition(r#"[{"id":"recurring","post_recurring":18446744073709551615}]"#)
                .unwrap_or_else(|_| panic!("a bounded recorded sequence parses"));
        assert_eq!(
            tasks[0].action,
            TaskAction::Reviewed(ReviewedCloseAction::PostRecurring {
                source_known_at: fgdb_types::CommitSeq(u64::MAX),
            })
        );
    }

    #[test]
    fn close_bank_task_requires_an_exact_manifest_and_preserves_dependencies() {
        let digest = "ab".repeat(32);
        for locator in [digest.clone(), format!("D:{digest}")] {
            let input = format!(
                r#"[{{"id":"cash","depends_on":["adjustments"],"verify_bank_reconciliation":"{locator}"}}]"#
            );
            let tasks = task_definition(&input).unwrap_or_else(|_| panic!("valid manifest task"));
            assert_eq!(tasks[0].depends_on, ["adjustments"]);
            assert_eq!(
                tasks[0].action,
                TaskAction::Reviewed(ReviewedCloseAction::VerifyBankReconciliation {
                    manifest_oid: fa_model::Oid([0xab; 32]),
                })
            );
        }
        for locator in [format!("C:{digest}"), "ab".repeat(31), "ab".repeat(33)] {
            let input = format!(r#"[{{"id":"cash","verify_bank_reconciliation":"{locator}"}}]"#);
            assert!(task_definition(&input).is_err(), "{locator}");
        }
    }

    #[test]
    fn issued_statement_task_requires_one_positive_bounded_ordinal() {
        for value in ["0", "-1", "4294967296", "null", "true", "\"1\"", "[]"] {
            let input =
                format!(r#"[{{"id":"issued","require_current_statement_issuance":{value}}}]"#);
            assert!(task_definition(&input).is_err(), "{input}");
        }
        for other in [
            r#""transition":"close""#,
            r#""verify_year_end_close":2026"#,
            r#""verify_bank_instrument_coverage":[]"#,
            r#""certificate":"C:00""#,
        ] {
            let input =
                format!(r#"[{{"id":"issued","require_current_statement_issuance":1,{other}}}]"#);
            assert!(task_definition(&input).is_err(), "{input}");
        }
        for ordinal in [1, u32::MAX] {
            let input = format!(
                r#"[{{"id":"issued","depends_on":["adjustments"],"require_current_statement_issuance":{ordinal}}}]"#
            );
            let tasks =
                task_definition(&input).unwrap_or_else(|_| panic!("valid issuance ordinal"));
            assert_eq!(tasks[0].depends_on, ["adjustments"]);
            assert_eq!(
                tasks[0].action,
                TaskAction::Reviewed(ReviewedCloseAction::RequireCurrentStatementIssuance {
                    ordinal
                })
            );
        }
    }

    #[test]
    fn complete_bank_coverage_canonicalizes_exact_manifests_and_preserves_empty_inventory() {
        let lower = "ab".repeat(32);
        let higher = "cd".repeat(32);
        let input = format!(
            r#"[{{"id":"banks","depends_on":["adjustments"],"verify_bank_instrument_coverage":["D:{higher}","{lower}"]}}]"#
        );
        let tasks =
            task_definition(&input).unwrap_or_else(|_| panic!("valid inventory coverage task"));
        assert_eq!(tasks[0].depends_on, ["adjustments"]);
        assert_eq!(
            tasks[0].action,
            TaskAction::Reviewed(ReviewedCloseAction::VerifyBankInstrumentCoverage {
                manifest_oids: vec![fa_model::Oid([0xab; 32]), fa_model::Oid([0xcd; 32])],
            })
        );
        let empty = task_definition(r#"[{"id":"banks","verify_bank_instrument_coverage":[]}]"#)
            .unwrap_or_else(|_| panic!("empty inventory can be proven"));
        assert_eq!(
            empty[0].action,
            TaskAction::Reviewed(ReviewedCloseAction::VerifyBankInstrumentCoverage {
                manifest_oids: vec![],
            })
        );
        let discovered =
            task_definition(r#"[{"id":"banks","verify_bank_instrument_coverage":true}]"#)
                .unwrap_or_else(|_| panic!("automatic bank coverage should parse"));
        assert_eq!(discovered[0].action, TaskAction::DiscoverBankCoverage);
        let duplicated = format!(
            r#"[{{"id":"banks","verify_bank_instrument_coverage":["D:{lower}","{lower}"]}}]"#
        );
        assert!(task_definition(&duplicated).is_err());
        let too_many =
            vec![format!("\"{lower}\""); fa_model::close_run::MAX_BANK_INSTRUMENT_COVERAGE + 1]
                .join(",");
        assert!(
            task_definition(&format!(
                r#"[{{"id":"banks","verify_bank_instrument_coverage":[{too_many}]}}]"#
            ))
            .is_err()
        );
    }
}
