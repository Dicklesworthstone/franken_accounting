//! Draft lifecycle and scenario counterfactual planning handlers
//! (plan §15.2; extracted from `cli.rs`, `fa-r8zg.5`).

use std::collections::BTreeMap;

use fa::book::Book;
use fa::{PostBatch, PostIntent};
use fa_journal::Capability;
use fa_model::EntryClass;
use fa_money::{Amount, Side, UnitId};
use fa_time::DateDay;
use fgdb_types::VId;

use crate::args::Args;
use crate::json::{Json, obj, s};

use super::{
    BuiltPost, Ctx, Fail, Out, admit_whole_book_read, batch_plan, build_post_request,
    build_post_request_with_prior, date_flag, draft_preview_only, hex, parse_digest, parse_json,
    plan_dimensions_text, post_batch_document, prepare_balancing_request, render_amount, req_str,
    scenario_batch, side_name, unhandled, usage,
};

const DEFAULT_DRAFT_SHOW_LIMIT: usize = 50;

/// The undated control records' recorded date: `--date`, else the book's
/// opening date (as `fa capability` uses).
pub(crate) fn control_date(
    args: &Args,
    book: &Book,
    capability: &Capability,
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
                .and_then(|periods| periods.first().map(|p| p.start))
        })
        .unwrap_or(DateDay(0));
    date_flag(args, default_date)
}

fn draft_name<'a>(args: &'a Args, sub: &str) -> Result<&'a str, Fail> {
    match args.positional.get(2) {
        Some(name) if args.positional.len() == 3 => Ok(name.as_str()),
        _ => Err(usage(
            format!("draft {sub} takes exactly one draft name"),
            format!("fa draft {sub} <name>"),
        )),
    }
}

/// One draft as robot data (plan §15.2, bead fa-s7x).
pub(crate) fn draft_json(view: &fa_journal::DraftView) -> Json {
    let closed = view.closed.as_ref();
    obj(vec![
        ("draft", s(format!("{:032x}", view.vid.0))),
        ("name", s(&view.body.name)),
        ("owner", s(format!("{:032x}", view.body.owner.0))),
        ("state", s(view.state.name())),
        ("opened_at", Json::Int(i128::from(view.opened_at.0))),
        ("intents", Json::Int(view.intents.len() as i128)),
        (
            "closed_at",
            closed.map_or(Json::Null, |c| Json::Int(i128::from(c.recorded_at.0))),
        ),
        (
            "closed_by",
            closed.map_or(Json::Null, |c| s(format!("{:032x}", c.by.0))),
        ),
        (
            "outcome",
            closed
                .and_then(|c| c.promoted.as_ref())
                .map_or(Json::Null, |(outcome, _)| s(format!("{:032x}", outcome.0))),
        ),
    ])
}

/// One planned intent as robot data: the entry its promotion will create.
pub(crate) fn draft_intent_json(
    book: &Book,
    planned: &fa_journal::PlannedIntent,
    show_evidence: bool,
) -> Json {
    let p = planned.intent.proposal();
    let entry = fa_model::entry_vid(
        book.context().book_id,
        &p.principal_ref.0.to_le_bytes(),
        &p.idempotency_key,
    );
    obj(vec![
        ("record", s(format!("{:032x}", planned.record.0))),
        ("recorded_at", Json::Int(i128::from(planned.recorded_at.0))),
        ("entry", s(format!("{:032x}", entry.0))),
        ("class", s(p.class.name().unwrap_or("?"))),
        ("effective_date", s(p.effective_date.render())),
        ("idempotency_key", s(hex(&p.idempotency_key))),
        ("legs", Json::Int(p.legs.len() as i128)),
        ("principal", s(format!("{:032x}", p.principal_ref.0))),
        (
            "evidence",
            if show_evidence {
                super::plan_commit::evidence_heads(p)
            } else {
                Json::Null
            },
        ),
    ])
}

/// Admit the named logical branch before a lifecycle command discloses the
/// book coordinate. The native lifecycle still checks ownership and state.
fn admit_named_draft_write(book: &Book, capability: &Capability, name: &str) -> Result<(), Fail> {
    fa_policy::admit_draft_container(
        capability,
        capability.holder(),
        fa_policy::Op::Post,
        book.context().book_id,
        fa_model::draft_branch(book.context().book_id, name),
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.admit_current(capability)??;
    Ok(())
}

/// Validate the owner's retained requests at one head. No Plan record or
/// promotion authority is produced. Bound delivery still journals access.
fn preview_open_draft(ctx: &mut Ctx<'_>, args: &Args, name: &str) -> Result<(), Fail> {
    for flag in [
        "--evidence",
        "--event",
        "--date",
        "--description",
        "--reason",
        "--balancing",
    ] {
        if args.flag(flag).is_some() {
            return Err(usage(
                format!("{flag} does not apply to whole-draft validation"),
                "supply only the draft name to validate, or append with --intent <file|->",
            ));
        }
    }
    let capability = ctx.capability(args, &["post"])?;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        admit_named_draft_write(book, &capability, name)
    })?;
    let preview = book.preview_draft(&capability, name)??;
    let at = match &preview {
        Some(plan) => plan.snapshot_seq(),
        None => book.head(&capability)??,
    };
    let (count, digest, human) = match preview {
        Some(plan) => {
            let count = plan.members().len();
            let digest = hex(&plan.digest().map_err(fa::BookError::from)?);
            (
                count,
                s(&digest),
                format!(
                    "draft {name} validated {count} intent(s) at {} without appending or posting\nplan digest {digest}",
                    at.0
                ),
            )
        }
        None => (0, Json::Null, format!("draft {name} is empty at {}", at.0)),
    };
    ctx.out.at_prefix(&book, at);
    ctx.out.event(
        "draft_preview",
        vec![
            (
                "draft",
                s(format!(
                    "{:032x}",
                    fa_model::draft_vid(book.context().book_id, name).0
                )),
            ),
            ("name", s(name)),
            ("snapshot_seq", Json::Int(i128::from(at.0))),
            ("member_count", Json::Int(count as i128)),
            ("plan_digest", digest),
        ],
        &human,
    );
    Ok(())
}

/// `fa draft new|plan|list|show|promote|discard` (plan §15.2, bead fa-s7x):
/// an intent log that reaches trunk only when a principal holding `approve`
/// who is not its owner promotes it, replaying every intent in one batch.
pub(super) fn draft_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let sub = args.positional.get(1).map(String::as_str);
    let source_hint =
        "use the source_digest from the current close dry-run --draft or bank match --draft review";
    let expected_source = match args.flag_all("--expect-source").as_slice() {
        [] => None,
        [digest] if sub == Some("promote") => Some(
            parse_digest(digest, "--expect-source")
                .map_err(|_| usage("--expect-source requires 64 hex digits", source_hint))?,
        ),
        _ => {
            return Err(usage(
                "--expect-source applies once to draft promote",
                source_hint,
            ));
        }
    };
    match sub {
        Some("new") => {
            let name = draft_name(args, "new")?.to_string();
            let capability = ctx.capability(args, &["post"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                admit_named_draft_write(book, &capability, &name)
            })?;
            let date = control_date(args, &book, &capability)?;
            let default_desc = format!("draft {name}");
            let description = args.flag("--description").unwrap_or(&default_desc);
            let opened = book.open_draft(capability, &name, date, description)??;
            ctx.out.at_book(&book)?;
            ctx.out.event(
                "draft_opened",
                draft_record_fields(&name, &opened),
                &format!(
                    "draft {name} {} at {}",
                    if opened.already_recorded {
                        "was already open"
                    } else {
                        "opened"
                    },
                    opened.recorded_at.0
                ),
            );
            Ok(())
        }
        Some("plan") => {
            let name = draft_name(args, "plan")?;
            if draft_preview_only("draft", args) {
                return preview_open_draft(ctx, args, name);
            }
            if args.flag_all("--intent").len() > 1 {
                return Err(usage(
                    "draft plan takes at most one --intent",
                    "supply one intent or an atomic batch in a single file",
                ));
            }
            let path = args.require("--intent", "entry.json (or - for stdin)")?;
            let text = ctx.files.read_text(path)?;
            let doc = parse_json(path, &text)?;
            plan_document_into_draft(ctx, args, name, None, &doc)
        }
        Some("list") => {
            let capability = ctx.capability(args, &["read"])?;
            let mut drafts = Vec::new();
            let book = ctx.books.open_admitted(args, |book| {
                drafts = book.drafts(&capability)??;
                Ok(())
            })?;
            ctx.out.at_book(&book)?;
            let human = if drafts.is_empty() {
                "no drafts in this book".to_string()
            } else {
                drafts
                    .iter()
                    .map(|d| {
                        format!(
                            "{} {} {} intent(s), owner {:032x}",
                            d.body.name,
                            d.state.name(),
                            d.intents.len(),
                            d.body.owner.0
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            ctx.out.event(
                "drafts",
                vec![("drafts", Json::Arr(drafts.iter().map(draft_json).collect()))],
                &human,
            );
            Ok(())
        }
        Some("show") => {
            let name = draft_name(args, "show")?.to_string();
            let bound = ctx.authority.is_some() || args.flag("--token").is_some();
            let capability = ctx.capability(args, &["read"])?;
            let whole_book_read = !bound
                || fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None).is_ok();
            let (mut book, view, show_evidence) = if bound {
                // The container admits branch-confined readers even when they
                // cannot observe the whole book. Decide before reading history.
                let show_evidence = capability.redaction().is_none() && whole_book_read;
                let mut found = None;
                let book = ctx.books.open_admitted(args, |book| {
                    found = book.draft_admitted(&capability, &name)??;
                    Ok(())
                })?;
                let Some(view) = found else {
                    return Err(fa_journal::draft::unknown_draft_refusal(
                        book.context().book_id,
                        &name,
                        Some(&capability),
                    )
                    .into());
                };
                (book, view, show_evidence)
            } else {
                let book = ctx.books.open(args)?;
                let Some(view) = book.draft(&capability, &name)?? else {
                    return Err(fa_journal::draft::unknown_draft_refusal(
                        book.context().book_id,
                        &name,
                        None,
                    )
                    .into());
                };
                (book, view, true)
            };
            let review_human = render_draft_review_human(
                &mut book,
                &capability,
                &view,
                whole_book_read,
                show_evidence,
            )?;
            ctx.out.at_book(&book)?;
            let intents: Vec<Json> = view
                .intents
                .iter()
                .map(|i| draft_intent_json(&book, i, show_evidence))
                .collect();
            let entries = view
                .closed
                .as_ref()
                .and_then(|c| c.promoted.as_ref())
                .map_or(Json::Null, |(_, entries)| {
                    Json::Arr(
                        entries
                            .iter()
                            .map(|e| s(format!("{:032x}", e.vid.0)))
                            .collect(),
                    )
                });
            ctx.out.event(
                "draft_detail",
                vec![
                    ("draft", draft_json(&view)),
                    ("evidence_visible", Json::Bool(show_evidence)),
                    ("intents", Json::Arr(intents)),
                    ("promoted_entries", entries),
                ],
                &review_human,
            );
            Ok(())
        }
        Some("promote") => {
            let name = draft_name(args, "promote")?.to_string();
            let capability = if expected_source.is_some() {
                ctx.capability(args, &["approve", "read"])?
            } else {
                ctx.capability(args, &["approve"])?
            };
            let mut book = ctx.books.open_admitted(args, |book| {
                book.admit_draft_promote(&capability, &name)??;
                if expected_source.is_some() {
                    admit_whole_book_read(book, &capability, &[], "promoting a reviewed draft")?;
                }
                Ok(())
            })?;
            let date = control_date(args, &book, &capability)?;
            let default_desc = format!("promote draft {name}");
            let description = args.flag("--description").unwrap_or(&default_desc);
            let promoted = if let Some(source) = expected_source {
                book.promote_reviewed_draft(capability, &name, date, description, source)??
            } else {
                book.promote_draft(capability, &name, date, description)??
            };
            ctx.out.at_book(&book)?;
            ctx.out.event(
                "draft_promoted",
                vec![
                    ("draft", s(format!("{:032x}", promoted.draft.0))),
                    ("name", s(&name)),
                    (
                        "control_entry",
                        s(format!("{:032x}", promoted.control_entry.0)),
                    ),
                    ("outcome", s(format!("{:032x}", promoted.outcome.0))),
                    (
                        "entries",
                        Json::Arr(
                            promoted
                                .entries
                                .iter()
                                .map(|e| s(format!("{:032x}", e.vid.0)))
                                .collect(),
                        ),
                    ),
                    (
                        "periods",
                        Json::Arr(promoted.periods.iter().map(s).collect()),
                    ),
                    ("recorded_at", Json::Int(i128::from(promoted.recorded_at.0))),
                    ("already_recorded", Json::Bool(promoted.already_recorded)),
                ],
                &format!(
                    "draft {name} promoted: {} entr{} at {}{}",
                    promoted.entries.len(),
                    if promoted.entries.len() == 1 {
                        "y"
                    } else {
                        "ies"
                    },
                    promoted.recorded_at.0,
                    if promoted.already_recorded {
                        " (already recorded)"
                    } else {
                        ""
                    }
                ),
            );
            Ok(())
        }
        Some("discard") => {
            let name = draft_name(args, "discard")?.to_string();
            let capability = ctx.capability(args, &["post"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                admit_named_draft_write(book, &capability, &name)
            })?;
            let date = control_date(args, &book, &capability)?;
            let default_desc = format!("discard draft {name}");
            let description = args
                .flag("--reason")
                .or_else(|| args.flag("--description"))
                .unwrap_or(&default_desc);
            let discarded = book.discard_draft(capability, &name, date, description)??;
            ctx.out.at_book(&book)?;
            ctx.out.event(
                "draft_discarded",
                draft_record_fields(&name, &discarded),
                &format!("draft {name} discarded at {}", discarded.recorded_at.0),
            );
            Ok(())
        }
        other => Err(unhandled("draft", other)),
    }
}

pub(super) fn draft_record_fields(
    name: &str,
    recorded: &fa_journal::DraftRecorded,
) -> Vec<(&'static str, Json)> {
    vec![
        ("draft", s(format!("{:032x}", recorded.draft.0))),
        ("name", s(name)),
        (
            "control_entry",
            s(format!("{:032x}", recorded.control_entry.0)),
        ),
        ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
        ("already_recorded", Json::Bool(recorded.already_recorded)),
    ]
}

fn open_erasable_or_erased(
    seal_key: &fa_model::SealKey,
    field: &fa_model::Erasable<String>,
    max_bytes: usize,
) -> String {
    match field.open(seal_key, max_bytes) {
        Ok(text) => text,
        Err(fa_model::EraseError::Sealed) => "[erased]".to_string(),
        Err(_) => "[unreadable]".to_string(),
    }
}

fn resolve_entry_period(book: &Book, proposal: &fa_model::EntryPayload) -> String {
    if let Some(ref p) = proposal.effective_period {
        return p.code.clone();
    }
    let cal = &book.context().calendar;
    cal.fiscal_year_of(proposal.effective_date)
        .and_then(|fy| cal.periods_for_year(fy))
        .ok()
        .and_then(|periods| {
            fa_time::resolve_period(&periods, proposal.effective_date, None)
                .ok()
                .map(|p| p.code.clone())
        })
        .unwrap_or_else(|| "unknown-period".to_string())
}

/// Complete human-readable draft review screen (`fa-r8zg.43` items 1–4, 6):
/// attention flags, per-period effect table, entry legs/parties/dimensions/
/// descriptions/memos/evidence grades, bounded paging, and bound review digest.
/// Strictly respects reader scope: hidden accounts show only hidden leg counts.
fn render_draft_review_human(
    book: &mut Book,
    capability: &Capability,
    view: &fa_journal::DraftView,
    whole_book_read: bool,
    show_evidence: bool,
) -> Result<String, Fail> {
    let mut lines = vec![format!(
        "draft {}: {}, {} planned intent(s), owner {:032x}",
        view.body.name,
        view.state.name(),
        view.intents.len(),
        view.body.owner.0
    )];

    // Resolve visible accounts (scoped capabilities only observe allowed account codes).
    let mut account_map: BTreeMap<VId, (String, String)> = BTreeMap::new();
    let allowed_codes = capability.accounts();
    if let Ok(Ok(accounts)) = book.accounts(capability) {
        for acct in accounts {
            if allowed_codes.is_none_or(|set| set.contains(&acct.code)) {
                account_map.insert(acct.vid, (acct.code, acct.name));
            }
        }
    }
    let mut doc_map: BTreeMap<fa_model::Oid, (u8, u8)> = BTreeMap::new();
    if show_evidence && let Ok(Ok(docs)) = book.documents(capability, None) {
        for d in docs {
            doc_map.insert(d.oid, (d.kind, d.grade));
        }
    }

    let seal_key = &book.context().seal_key;
    let units = &book.context().units;
    let ceilings = capability.ceilings();

    // 1. Attention section at the top.
    let mut attention = Vec::new();
    if capability.holder() == view.body.owner {
        attention.push(
            "ATTENTION: you are the owner of this draft; a different Human approver must promote it (SoD)".to_string(),
        );
    }
    for (idx, planned) in view.intents.iter().enumerate() {
        let p = planned.intent.proposal();
        let class_name = p.class.name().unwrap_or("?");
        if p.evidence.is_empty() && !p.legs.is_empty() {
            attention.push(format!(
                "ATTENTION: entry #{} ({class_name} {}) cites no evidence document",
                idx + 1,
                p.effective_date.render()
            ));
        }
        if !ceilings.is_empty() {
            for leg in &p.legs {
                if let Some(&cap_max) = ceilings.get(&leg.amount.unit)
                    && leg.amount.mantissa > cap_max
                {
                    let amt = render_amount(leg.amount, units)
                        .unwrap_or_else(|_| format!("{}", leg.amount.mantissa));
                    let lim = render_amount(Amount::new(leg.amount.unit, cap_max), units)
                        .unwrap_or_else(|_| format!("{cap_max}"));
                    attention.push(format!(
                        "ATTENTION: entry #{} ({class_name} {}) leg {amt} exceeds your ceiling {lim}",
                        idx + 1,
                        p.effective_date.render()
                    ));
                    break;
                }
            }
        }
    }
    if !attention.is_empty() {
        lines.extend(attention);
    }

    // 2. Aggregate visible effect table per (period, account, unit_id).
    let mut effects: BTreeMap<(String, VId, u32), (i128, i128)> = BTreeMap::new();
    let mut hidden_total = 0usize;
    let mut touched_periods: BTreeMap<String, ()> = BTreeMap::new();
    for planned in &view.intents {
        let p = planned.intent.proposal();
        let period = resolve_entry_period(book, p);
        for leg in &p.legs {
            let visible = if whole_book_read {
                true
            } else {
                account_map.contains_key(&leg.account_ref)
            };
            if !visible {
                hidden_total += 1;
                continue;
            }
            touched_periods.insert(period.clone(), ());
            let slot = effects
                .entry((period.clone(), leg.account_ref, leg.amount.unit.0))
                .or_insert((0, 0));
            match leg.side {
                Side::Debit => slot.0 = slot.0.saturating_add(leg.amount.mantissa),
                Side::Credit => slot.1 = slot.1.saturating_add(leg.amount.mantissa),
            }
        }
    }
    if !effects.is_empty() {
        let mut current_balances: BTreeMap<(String, VId, u32), i128> = BTreeMap::new();
        if whole_book_read {
            for period in touched_periods.keys() {
                if let Ok(Ok(tb)) = book.trial_balance(capability, std::slice::from_ref(period)) {
                    for row in tb.rows {
                        current_balances.insert(
                            (period.clone(), row.account, row.unit_id),
                            row.debits.saturating_sub(row.credits),
                        );
                    }
                }
            }
        }
        lines.push("Effect summary:".to_string());
        for ((period, acct_vid, unit_id), (dr, cr)) in &effects {
            let delta = dr.saturating_sub(*cr);
            let (code, acct_name) = account_map.get(acct_vid).map_or_else(
                || (format!("{:032x}", acct_vid.0), String::new()),
                |v| v.clone(),
            );
            let change = render_amount(Amount::new(UnitId(*unit_id), delta), units)
                .unwrap_or_else(|_| format!("{delta}"));
            if whole_book_read {
                let before = current_balances
                    .get(&(period.clone(), *acct_vid, *unit_id))
                    .copied()
                    .unwrap_or(0);
                let after = before.saturating_add(delta);
                let before_str = render_amount(Amount::new(UnitId(*unit_id), before), units)
                    .unwrap_or_else(|_| format!("{before}"));
                let after_str = render_amount(Amount::new(UnitId(*unit_id), after), units)
                    .unwrap_or_else(|_| format!("{after}"));
                lines.push(format!(
                    "  {period}  {code} ({acct_name})  before={before_str}  change={change}  after={after_str}"
                ));
            } else {
                lines.push(format!("  {period}  {code} ({acct_name})  change={change}"));
            }
        }
        if hidden_total > 0 {
            lines.push(format!(
                "  ({hidden_total} leg(s) outside your account scope omitted from effect table)"
            ));
        }
    }

    // 3. Detailed entry list (bounded to DEFAULT_DRAFT_SHOW_LIMIT with explicit omission count).
    let total = view.intents.len();
    let shown = total.min(DEFAULT_DRAFT_SHOW_LIMIT);
    for (idx, planned) in view.intents.iter().take(shown).enumerate() {
        let p = planned.intent.proposal();
        let class_name = p.class.name().unwrap_or("?");
        let desc = open_erasable_or_erased(
            seal_key,
            &p.description,
            fa_model::limits::MAX_DESCRIPTION_BYTES,
        );
        let key_display = std::str::from_utf8(&p.idempotency_key)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|_| hex(&p.idempotency_key));
        lines.push(format!(
            "  #{} {} {} key={} desc=\"{}\"",
            idx + 1,
            class_name,
            p.effective_date.render(),
            key_display,
            desc
        ));
        let mut entry_hidden = 0usize;
        for leg in &p.legs {
            let visible = if whole_book_read {
                true
            } else {
                account_map.contains_key(&leg.account_ref)
            };
            if !visible {
                entry_hidden += 1;
                continue;
            }
            let (code, acct_name) = account_map.get(&leg.account_ref).map_or_else(
                || (format!("{:032x}", leg.account_ref.0), String::new()),
                |v| v.clone(),
            );
            let amt = render_amount(leg.amount, units)
                .unwrap_or_else(|_| format!("{}", leg.amount.mantissa));
            let dims = if leg.dimension_set.is_empty() {
                String::new()
            } else {
                format!(" dims=[{}]", plan_dimensions_text(&leg.dimension_set))
            };
            let memo = leg.memo.as_ref().map_or_else(String::new, |m| {
                format!(
                    " memo=\"{}\"",
                    open_erasable_or_erased(seal_key, m, fa_model::limits::MAX_MEMO_BYTES)
                )
            });
            lines.push(format!(
                "    {}  {} ({})  {}{dims}{memo}",
                side_name(leg.side),
                code,
                acct_name,
                amt
            ));
        }
        if entry_hidden > 0 {
            lines.push(format!(
                "    ({entry_hidden} leg(s) outside your account scope)"
            ));
        }
        if show_evidence && !p.evidence.is_empty() {
            let ev_parts: Vec<String> = p
                .evidence
                .iter()
                .map(|e| {
                    let meta = doc_map
                        .get(&e.document_oid)
                        .map_or_else(String::new, |(kind, grade)| {
                            format!(" kind={kind} grade={grade}")
                        });
                    format!("doc:{} (role={}{meta})", hex(&e.document_oid.0), e.role)
                })
                .collect();
            lines.push(format!("    evidence: {}", ev_parts.join(", ")));
        }
    }
    if total > shown {
        lines.push(format!(
            "  ... omitted {} of {total} planned entries",
            total - shown
        ));
    }

    // 4. Bound review digest for promotion (`--expect-source`).
    if let Ok(Ok(Some(review))) = book.draft_review_digest(capability, &view.body.name) {
        if whole_book_read {
            let digest_hex = hex(&review.source_digest);
            lines.push(format!(
                "source_digest: {digest_hex} (effective_seq {})",
                review.effective_known_at.0
            ));
            lines.push(format!(
                "promote: fa draft promote {} --expect-source {digest_hex} --as <approver> --yes",
                view.body.name
            ));
        } else if let Some(entries_digest) = review.entries_only_digest {
            let digest_hex = hex(&entries_digest);
            lines.push(format!(
                "entries_only_digest: {digest_hex} (draft entries only; later trunk commits not checked)"
            ));
            lines.push(format!(
                "promote: fa draft promote {} --expect-source {digest_hex} --as <approver> --yes",
                view.body.name
            ));
        }
    }

    Ok(lines.join("\n"))
}

/// `fa post|reverse|reserve|resolve --draft <name>` and `fa draft plan`
/// (plan §15.2 `plan_in_draft`): build the intent exactly as the command
/// would post it, rehearse it under every posting law, and journal it into
/// the draft. Nothing reaches trunk until the draft is promoted.
pub(super) fn plan_document_into_draft(
    ctx: &mut Ctx<'_>,
    args: &Args,
    name: &str,
    forced: Option<EntryClass>,
    doc: &Json,
) -> Result<(), Fail> {
    if args.switch("--dry-run") || args.flag("--plan-out").is_some() {
        return Err(usage(
            "--draft journals a rehearsed intent into the draft; it is not a dry run",
            "drop --dry-run/--plan-out to plan into the draft, or drop --draft to rehearse only",
        ));
    }
    if doc.get("intents").is_some() {
        if forced.is_some() {
            return Err(usage(
                "this typed entry command accepts one intent, not a PostBatch",
                "append the batch with fa batch --intent <file> --draft <name>",
            ));
        }
        return post_batch_document(ctx, args, doc, Some(name));
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(args, crate::fx::request_ops(args, doc))?;
    let with_read = ctx.capability(args, &["read", "post"])?;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted(args, |book| {
        crate::fx::admit_draft_intent_sources(book, &capability, doc, name)
    })?;
    let capability = if crate::fx::transfers_carrying_value(&book, doc) {
        with_read.clone()
    } else {
        capability
    };
    let earlier = batch_plan::draft_entries(&mut book, &capability, name, doc)?;
    let BuiltPost { request: req, .. } = build_post_request_with_prior(
        out,
        &mut book,
        args,
        forced,
        doc,
        who,
        capability,
        &earlier,
        Some(name),
    )?;
    let req = prepare_balancing_request(args, req)?;
    // A similar entry (plan §10.4; fa-d5un) may be recorded, or staged earlier
    // in this draft; `--allow-duplicate <reason>` has already answered both.
    let staged_entries: Vec<fa_model::Entry> = if args.flag("--allow-duplicate").is_none() {
        match book.draft_entries(&with_read, name) {
            Ok(Ok(entries)) => entries,
            _ => Vec::new(),
        }
    } else {
        Vec::new()
    };
    let mut staged_peers: Vec<(VId, &fa_model::EntryPayload)> =
        Vec::with_capacity(staged_entries.len());
    for entry in &staged_entries {
        if let Ok(vid) = batch_plan::proposal_vid(&entry.proposal) {
            staged_peers.push((vid, &entry.proposal));
        }
    }
    super::posting::check_similar_entries(
        out,
        &book,
        args,
        &req.proposal,
        &with_read,
        &staged_peers,
    )?;
    let intent = PostIntent::new(req.proposal, req.approvals).map_err(|e| {
        usage(
            format!("cannot plan this entry: {e}"),
            "check the entry intent",
        )
    })?;
    plan_intent_into_draft(out, &mut book, req.capability, name, intent)
}

/// Append one complete typed batch without discarding its native profile.
/// The retained preview and record identify every member of the atomic append.
pub(crate) fn plan_batch_into_draft(
    out: &Out,
    book: &mut Book,
    capability: Capability,
    name: &str,
    batch: PostBatch,
) -> Result<(), Fail> {
    let planned = book.plan_batch_into_draft(capability, name, batch.clone())??;
    batch_plan::emit_draft(out, book, name, &batch, &planned)
}

pub(crate) fn plan_fx_close_batch_into_draft(
    out: &Out,
    book: &mut Book,
    capability: Capability,
    name: &str,
    batch: PostBatch,
    selected: &[fa::PreparedFxRevaluation],
) -> Result<(), Fail> {
    let planned =
        book.plan_fx_close_batch_into_draft(capability, name, batch.clone(), selected)??;
    batch_plan::emit_draft(out, book, name, &batch, &planned)
}

/// Append one exact intent and expose the kernel's retained ordered preview.
/// Source-derived commands use this after authenticating their complete review
/// bytes, so the surface never reconstructs or changes the reviewed proposal.
pub(crate) fn plan_intent_into_draft(
    out: &Out,
    book: &mut Book,
    capability: Capability,
    name: &str,
    intent: PostIntent,
) -> Result<(), Fail> {
    let entry = batch_plan::proposal_vid(intent.proposal())?;
    let planned = book.plan_into_draft(capability, name, intent)??;
    emit_draft_intent_planned(out, book, name, entry, &planned)
}

pub(super) fn emit_draft_intent_planned(
    out: &Out,
    book: &Book,
    name: &str,
    entry: VId,
    planned: &fa_journal::DraftPlanned,
) -> Result<(), Fail> {
    out.at_book(book)?;
    let (plan_digest, proposal_digest, balancing) = match &planned.plan {
        Some(preview) => {
            let member = preview.members().last().ok_or_else(|| {
                Fail::Internal("an admitted draft preview has no appended member".into())
            })?;
            let balancing = fa_journal::limit::balancing_request(member.intent.proposal())
                .map_err(|error| Fail::Internal(format!("draft balancing request: {error}")))?
                .map(|(ordinal, requested)| {
                    let leg = member
                        .entry
                        .proposal
                        .legs
                        .get(usize::from(ordinal))
                        .ok_or_else(|| {
                            Fail::Internal("an admitted draft lost its balancing leg".into())
                        })?;
                    Ok::<_, Fail>((
                        render_amount(
                            Amount::new(leg.amount.unit, requested),
                            &book.context().units,
                        )?,
                        render_amount(leg.amount, &book.context().units)?,
                    ))
                })
                .transpose()?;
            (
                s(hex(&preview.digest().map_err(|error| {
                    Fail::Internal(format!("encode the ordered draft preview: {error}"))
                })?)),
                s(hex(&member.entry.proposal_digest)),
                balancing,
            )
        }
        None => (Json::Null, Json::Null, None),
    };
    let recorded = &planned.recorded;
    let mut fields = draft_record_fields(name, recorded);
    fields.push(("entry", s(format!("{:032x}", entry.0))));
    fields.push(("plan_digest", plan_digest));
    fields.push(("proposal_digest", proposal_digest));
    fields.push((
        "requested",
        balancing
            .as_ref()
            .map_or(Json::Null, |(requested, _)| s(requested)),
    ));
    fields.push((
        "moved",
        balancing.as_ref().map_or(Json::Null, |(_, moved)| s(moved)),
    ));
    let balancing_detail = balancing.map_or(String::new(), |(requested, moved)| {
        format!("; requested {requested}, reviewed {moved}")
    });
    out.event(
        "draft_planned",
        fields,
        &format!(
            "planned into draft {name} (entry {:032x} on promotion){balancing_detail}{}",
            entry.0,
            if recorded.already_recorded {
                "; already planned"
            } else {
                ""
            }
        ),
    );
    Ok(())
}

/// `fa post|invoice|bill|receipt|payment --scenario <name>` and `fa scenario
/// run` (plan §15.2, bead fa-k07b): build the intent exactly as the command
/// would post it, rehearse it on the scenario's materialization (trunk at
/// the fork sequence plus every earlier intent of the scenario), and journal
/// it into the scenario. Trunk receives the record, never the entry.
pub(crate) fn plan_document_into_scenario(
    ctx: &mut Ctx<'_>,
    args: &Args,
    name: &str,
    forced: Option<EntryClass>,
    doc: &Json,
) -> Result<(), Fail> {
    if args.flag_all("--scenario").len() > 1 || name.is_empty() {
        return Err(usage(
            "--scenario needs one nonempty name",
            "select one scenario with --scenario <name>",
        ));
    }
    if args.flag("--draft").is_some() {
        return Err(usage(
            "--draft and --scenario name different intent logs; nothing was planned",
            "plan into the draft with --draft <name>, or run in the scenario with --scenario <name>",
        ));
    }
    if args.switch("--dry-run") || args.flag("--plan-out").is_some() {
        return Err(usage(
            "--scenario rehearses the intent on the scenario and journals it there; it is not a dry run",
            "drop --dry-run/--plan-out to run the intent in the scenario, or drop --scenario to rehearse it on trunk",
        ));
    }
    if doc.get("intents").is_some() {
        if forced.is_some() {
            return Err(usage(
                "this typed entry command accepts one intent, not a PostBatch",
                "run the complete batch with fa batch --intent <file> --scenario <name>",
            ));
        }
        return scenario_batch::run(ctx, args, name, doc);
    }
    let who = ctx.principal(args);
    // A dependent EntryRef binds its scenario target, including its seal.
    let reads_target = !batch_plan::dependency_targets(doc)?.is_empty();
    // A PPA rehearsal reads retained-earnings role history; dependent targets
    // materialize the owned scenario via `book.scenario`. These implied ops
    // apply only to the embedded owner; a bound capability or explicit `--grant`
    // is unchanged.
    let implied: &[&str] =
        if reads_target || doc.get("relates_to").is_some() || args.flag("--relates-to").is_some() {
            &["read", "post"]
        } else {
            crate::fx::request_ops(args, doc)
        };
    let capability = ctx.capability(args, implied)?;
    let out = &ctx.out;
    // Current authority to run intents in a scenario is admitted before the
    // book, its frontier or the scenario is disclosed.
    let mut book = ctx.books.open_admitted(args, |book| {
        if reads_target {
            // A named target may belong to another entry class. As with a
            // draft dependency, a whole-book Post grant can derive the
            // reference but gains no reusable read capability.
            fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        book.admit_scenario_plan(&capability)??;
        crate::fx::admit_intent_sources(book, &capability, doc)?;
        Ok(())
    })?;
    let (built, retained) = if doc.get("fx").is_some() || doc.get("external_subledger").is_some() {
        build_scenario_source_request(out, &mut book, args, forced, doc, who, &capability, name)?
    } else if reads_target {
        let mut scenario = scenario_batch::source_book(&mut book, &capability, name)?;
        let prepared = scenario_batch::preparation_capability(&capability)?;
        let mut built =
            build_post_request(out, &mut scenario.book, args, forced, doc, who, prepared)?;
        // Only the original current capability can authorize the retained Plan.
        built.request.capability = capability;
        (built, None)
    } else {
        (
            build_post_request(out, &mut book, args, forced, doc, who, capability)?,
            None,
        )
    };
    let BuiltPost { request: req, .. } = built;
    let req = prepare_balancing_request(args, req)?;
    let intent = PostIntent::new(req.proposal, req.approvals).map_err(|e| {
        usage(
            format!("cannot run this entry in a scenario: {e}"),
            "check the entry intent",
        )
    })?;
    let intent = if args
        .positional
        .first()
        .is_some_and(|verb| verb == "invoice")
    {
        crate::typed::scope_scenario_invoice(&book, &req.capability, name, &intent)?
    } else {
        intent
    };
    let intent = scenario_batch::preserve_retained_member(&book, intent, retained.as_ref())?;
    let entry = batch_plan::proposal_vid(intent.proposal())?;
    let run = book.run_in_scenario(req.capability, name, intent)??;
    out.at_book(&book)?;
    let recorded = &run.recorded;
    out.event(
        "scenario_run",
        vec![
            ("scenario", s(format!("{:032x}", recorded.scenario.0))),
            ("name", s(name)),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control_entry.0)),
            ),
            ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
            ("ordinal", Json::Int(run.ordinal as i128)),
            ("entry", s(format!("{:032x}", entry.0))),
            ("rehearsed", Json::Bool(run.rehearsed.is_some())),
        ],
        &format!(
            "ran in scenario {name} as intent #{} (entry {:032x} in the scenario; trunk unchanged){}",
            run.ordinal,
            entry.0,
            if recorded.already_recorded {
                "; already recorded"
            } else {
                ""
            }
        ),
    );
    Ok(())
}

/// Derive retained-source effects at the scenario's original operation prefix.
/// Rate evidence, external detail and independent reviews must all exist in
/// that isolated history. Later trunk deliveries and attestations cannot
/// enter a frozen counterfactual or change the basis of its exact retry.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_scenario_source_request(
    out: &Out,
    book: &mut Book,
    args: &Args,
    forced: Option<EntryClass>,
    doc: &Json,
    principal: VId,
    capability: &Capability,
    name: &str,
) -> Result<(BuiltPost, Option<PostIntent>), Fail> {
    let key = req_str(doc, "idempotency_key", "intent")?;
    let key = super::document_claim::request_key(book, capability, args, key)?;
    let source_key = if args
        .positional
        .first()
        .is_some_and(|verb| verb == "invoice")
    {
        crate::typed::scope_scenario_invoice_key(book, capability, name, key.as_bytes())?
    } else {
        key.as_bytes().to_vec()
    };
    let (mut scenario, retained) =
        book.materialize_scenario_intent_source(capability, name, &source_key)??;
    let prepared = scenario_batch::preparation_capability(capability)?;
    let mut built = build_post_request(
        out,
        &mut scenario.book,
        args,
        forced,
        doc,
        principal,
        prepared,
    )?;
    // The preparation grant exists only inside the isolated scratch history.
    built.request.capability = capability.clone();
    Ok((built, retained))
}

/// One complete receipt for every atomic counterfactual operation. Typed
/// invoices and generic batches share the record, ordering and retry contract.
pub(crate) fn emit_scenario_batch(
    out: &Out,
    book: &Book,
    name: &str,
    batch: &PostBatch,
    run: &fa::ScenarioBatchRun,
) -> Result<(), Fail> {
    let members = batch
        .members()
        .iter()
        .enumerate()
        .map(|(index, member)| {
            let entry = batch_plan::proposal_vid(member.proposal())?;
            Ok(obj(vec![
                ("ordinal", Json::Int((run.ordinal + index) as i128)),
                ("entry", s(format!("{:032x}", entry.0))),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let recorded = &run.recorded;
    out.at_book(book)?;
    out.event(
        "scenario_batch_run",
        vec![
            ("scenario", s(format!("{:032x}", recorded.scenario.0))),
            ("name", s(name)),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control_entry.0)),
            ),
            ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
            ("ordinal", Json::Int(run.ordinal as i128)),
            ("members", Json::Arr(members)),
            ("rehearsed", Json::Bool(!run.rehearsed.is_empty())),
        ],
        &format!(
            "ran atomic batch in scenario {name} as {} intents from #{}{}",
            batch.members().len(),
            run.ordinal,
            if recorded.already_recorded {
                "; already recorded"
            } else {
                ""
            }
        ),
    );
    Ok(())
}
