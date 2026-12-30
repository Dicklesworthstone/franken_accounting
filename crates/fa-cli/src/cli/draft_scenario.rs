//! Draft lifecycle and scenario counterfactual planning handlers
//! (plan §15.2; extracted from `cli.rs`, `fa-r8zg.5`).

use fa::book::Book;
use fa::{PostBatch, PostIntent};
use fa_journal::Capability;
use fa_model::EntryClass;
use fa_money::Amount;
use fa_time::DateDay;
use fgdb_types::VId;

use crate::args::Args;
use crate::json::{Json, obj, s};

use super::entry_review::{self, Attention, Effects, Planned};
use super::{
    BuiltPost, Ctx, Fail, Out, admit_whole_book_read, batch_plan, build_post_request,
    build_post_request_with_prior, date_flag, draft_preview_only, hex, parse_digest, parse_json,
    post_batch_document, prepare_balancing_request, render_amount, req_str, scenario_batch,
    unhandled, usage,
};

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

/// One planned intent, as robot data and as text: the entry its promotion
/// will create, and what that entry says.
pub(crate) fn draft_intent(
    book: &Book,
    index: usize,
    planned: &fa_journal::PlannedIntent,
    reviewed: &fa::ReviewedEntry,
) -> Result<(Json, Vec<String>), Fail> {
    let p = planned.reviewed_proposal();
    let entry = fa_model::entry_vid(
        book.context().book_id,
        &p.principal_ref.0.to_le_bytes(),
        &p.idempotency_key,
    );
    let (content, content_lines) = entry_review::entry(
        book,
        &Planned {
            vid: entry,
            proposal: p,
            amounts_settled: planned.resolved_entry.is_some(),
        },
        reviewed,
    )?;
    let key = std::str::from_utf8(&p.idempotency_key)
        .map_or_else(|_| hex(&p.idempotency_key), |key| format!("{key:?}"));
    let mut lines = vec![format!(
        "  #{} {} {} in {} key={key} desc={} by {:032x}",
        index + 1,
        p.class.name().unwrap_or("?"),
        p.effective_date.render(),
        reviewed.period.as_deref().unwrap_or("no single period"),
        entry_review::text_human(&reviewed.description),
        p.principal_ref.0
    )];
    lines.extend(content_lines);
    let json = obj(vec![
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
            if reviewed.documents.is_some() {
                super::plan_commit::evidence_heads(p)
            } else {
                Json::Null
            },
        ),
        ("content", content),
    ]);
    Ok((json, lines))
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
    entry_review::refuse_paging(args, sub, "fa draft show <name> --all")?;
    let source_hint = "use the source_digest from a current draft show, close dry-run --draft or bank match --draft review";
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
            let capability = ctx.capability(args, &["read"])?;
            let bound = ctx.authority.is_some() || args.flag("--token").is_some();
            let mut found = None;
            let mut book = if bound {
                // The container admits branch-confined readers even when they
                // cannot observe the whole book. Decide before reading history.
                ctx.books.open_admitted(args, |book| {
                    found = book.draft_admitted(&capability, &name)??;
                    Ok(())
                })?
            } else {
                let book = ctx.books.open(args)?;
                found = book.draft(&capability, &name)??;
                book
            };
            let Some(view) = found else {
                return Err(fa_journal::draft::unknown_draft_refusal(
                    book.context().book_id,
                    &name,
                    bound.then_some(&capability),
                )
                .into());
            };
            show_draft(&ctx.out, args, &mut book, &capability, &view)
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

/// What this reader can hold the draft to: the review digest `fa draft
/// promote --expect-source` takes, or, without the whole book, a digest of
/// the draft's entries.
struct PromotionDigest {
    /// Binds the draft and the book position it was reviewed at.
    source: Option<([u8; 32], fgdb_types::CommitSeq)>,
    /// Binds the draft's entries only, for a reader without the whole book.
    entries_only: Option<[u8; 32]>,
}

impl PromotionDigest {
    fn fields(&self) -> Vec<(&'static str, Json)> {
        vec![
            (
                "source_digest",
                self.source
                    .map_or(Json::Null, |(digest, _)| s(hex(&digest))),
            ),
            (
                "source_known_at",
                self.source
                    .map_or(Json::Null, |(_, at)| Json::Int(i128::from(at.0))),
            ),
            (
                "entries_only_digest",
                self.entries_only
                    .map_or(Json::Null, |digest| s(hex(&digest))),
            ),
        ]
    }

    fn lines(&self, name: &str) -> Vec<String> {
        if let Some((digest, at)) = self.source {
            let digest = hex(&digest);
            let flags = format!("--expect-source {digest} --as <approver> --yes");
            return vec![
                format!("source_digest: {digest} (effective_seq {})", at.0),
                format!(
                    "promote: {}",
                    entry_review::command("draft promote", name, &flags)
                ),
            ];
        }
        if let Some(digest) = self.entries_only {
            return vec![
                format!("entries_only_digest: {} (the draft's entries)", hex(&digest)),
                "Whether the draft still applies to today's book was not checked. That, and promoting it, needs a capability that reads the whole book."
                    .to_string(),
            ];
        }
        Vec::new()
    }
}

/// `fa draft show <name>`: the screen a draft is approved from (bead
/// fa-r8zg.43). What needs attention comes first, then the effect on the
/// balances, then the entries with every leg this reader reaches, and last
/// the digest a promotion can name. The text and the robot form carry the
/// same content.
fn show_draft(
    out: &Out,
    args: &Args,
    book: &mut Book,
    capability: &Capability,
    view: &fa_journal::DraftView,
) -> Result<(), Fail> {
    let name = view.body.name.as_str();
    let total = view.intents.len();
    let page = entry_review::page(args, total, "draft show", name)?;
    let open = view.state == fa_journal::DraftState::Open;
    let proposals: Vec<&fa_model::EntryPayload> = view
        .intents
        .iter()
        .map(fa_journal::PlannedIntent::reviewed_proposal)
        .collect();
    // The entries of a closed draft are on trunk or gone: a dry run no longer
    // says anything about them.
    let warn = if open { page.clone() } else { 0..0 };
    let entries = book.review_entries(
        capability,
        fa_model::draft_branch(book.context().book_id, name),
        &proposals,
        warn,
    )??;
    let hidden: usize = entries.iter().map(|entry| entry.hidden_legs).sum();
    let legs: usize = proposals.iter().map(|proposal| proposal.legs.len()).sum();

    let own_draft = capability.holder() == view.body.owner;
    // Bank matches take effect when someone confirms them. A draft that only
    // proposes some has nothing to promote.
    let only_proposes = total == 0 && !view.bank_proposals.is_empty();
    let mut attention = entry_review::attention(book, &entries, own_draft)?;
    if own_draft && open && !only_proposes {
        attention.insert(
            0,
            Attention::whole_plan(
                "OwnDraft",
                "you are the owner of this draft; a different Human approver must promote it (SoD)"
                    .into(),
            ),
        );
    }
    // A comparison of whole balances would show a hidden leg by its effect.
    let whole_book = hidden == 0
        && fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None)
            .and_then(|()| fa_policy::require_class(capability, None))
            .is_ok();
    let effects = if !open {
        Effects::NotShown(format!("the draft is {}", view.state.name()))
    } else if !whole_book {
        Effects::NotShown("balances need a capability that reads the whole book".into())
    } else if view.intents.is_empty() {
        Effects::Shown(Vec::new())
    } else {
        entry_review::effects(book, capability, name, &mut attention)?
    };
    let promotable = open
        && !only_proposes
        && !matches!(
            effects,
            Effects::NoLongerApplies(_) | Effects::NotRehearsed(_)
        );
    let digest = if promotable {
        book.draft_review_digest(capability, name)??
    } else {
        None
    };
    let digest = PromotionDigest {
        source: digest
            .as_ref()
            .filter(|_| whole_book)
            .map(|review| (review.source_digest, review.effective_known_at)),
        entries_only: digest
            .as_ref()
            .filter(|_| !whole_book)
            .and_then(|review| review.entries_only_digest),
    };
    let proposed = if whole_book && !view.bank_proposals.is_empty() {
        book.draft_bank_proposals(capability, name)??
    } else {
        Vec::new()
    };
    let discarded = view.state == fa_journal::DraftState::Discarded;
    let (proposed_lines, proposed) = crate::bank::drafted_proposals(&proposed, discarded, book)?;

    out.at_book(book)?;
    let mut lines = vec![format!(
        "draft {}: {}, {total} planned intent(s), {legs} leg(s), owner {:032x}",
        entry_review::plain(name),
        view.state.name(),
        view.body.owner.0
    )];
    if hidden > 0 {
        lines.push(format!(
            "{hidden} of {legs} leg(s) are outside your capability's scope: you see that they exist, not what they say"
        ));
    }
    lines.extend(entry_review::attention_lines(&attention));
    lines.extend(entry_review::effects_lines(book, &effects)?);
    if whole_book {
        lines.extend(view.bank_sources.iter().map(|source| {
            format!(
                "Seals the bank statement recorded at sequence {} by {:032x}, whose lines are not shown here",
                source.recorded_at.0, source.entry_ref.vid.0
            )
        }));
    }
    lines.extend(proposed_lines);
    let mut intents = Vec::with_capacity(page.len());
    for index in page.clone() {
        let (json, text) = draft_intent(book, index, &view.intents[index], &entries[index])?;
        intents.push(json);
        lines.extend(text);
    }
    lines.extend(entry_review::omitted_line(&page, total, "draft show", name));
    lines.extend(digest.lines(name));

    let promoted = view
        .closed
        .as_ref()
        .and_then(|closed| closed.promoted.as_ref())
        .map_or(Json::Null, |(_, entries)| {
            Json::Arr(
                entries
                    .iter()
                    .map(|entry| s(format!("{:032x}", entry.vid.0)))
                    .collect(),
            )
        });
    let mut fields = vec![
        ("draft", draft_json(view)),
        (
            "evidence_visible",
            Json::Bool(fa::evidence_visible(capability)),
        ),
        ("attention", entry_review::attention_json(&attention)),
        ("legs", Json::Int(legs as i128)),
        ("hidden_legs", Json::Int(hidden as i128)),
    ];
    fields.extend(entry_review::effects_fields(book, &effects)?);
    fields.push((
        "bank_statements",
        if whole_book {
            Json::Arr(
                view.bank_sources
                    .iter()
                    .map(crate::bank::draft_source_json)
                    .collect(),
            )
        } else {
            Json::Null
        },
    ));
    fields.push((
        "bank_proposals",
        if whole_book {
            Json::Arr(proposed)
        } else {
            Json::Null
        },
    ));
    fields.push(("intents", Json::Arr(intents)));
    fields.extend(entry_review::page_fields(&page, total));
    fields.extend(digest.fields());
    fields.push(("promoted_entries", promoted));
    out.event("draft_detail", fields, &lines.join("\n"));
    Ok(())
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
    // in this draft. A caller who may only post does not read the draft, and
    // the check says that nothing was compared.
    let staged = match batch_plan::staged_entries(&mut book, &with_read, name) {
        Ok(staged) => staged,
        Err(Fail::Refusal(_)) => Vec::new(),
        Err(other) => return Err(other),
    };
    let staged: Vec<_> = staged
        .iter()
        .map(|(vid, entry)| (*vid, &entry.proposal))
        .collect();
    let reason = super::posting::duplicate_reason(args, doc)?;
    super::posting::check_similar_entries(
        out,
        &book,
        reason.as_deref(),
        &req.proposal,
        &with_read,
        &staged,
        false,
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
            build_post_request(out, &mut scenario.book, args, forced, doc, who, prepared)
                .map_err(|failure| scenario_batch::at_the_fork(&scenario, failure))?;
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
    )
    .map_err(|failure| scenario_batch::at_the_fork(&scenario, failure))?;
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
