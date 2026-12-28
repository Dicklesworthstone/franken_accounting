//! Portable atomic batch rehearsal and commit on the shared CLI/MCP surface.

use std::collections::BTreeMap;

use fa::{BatchPlan, PostIntent};
use fa_model::{
    ControlPayload, Disposition, Entry, EntryClass, EntryOrigin, EntryPayload, LegPayload,
};
use fa_policy::Capability;
use fgdb_types::VId;

use super::{
    Args, Book, Condition, Ctx, Fail, Files, Json, Out, ReasonCodes, gate, hex, lineage_json, obj,
    parse_vid, plan_dimensions_json, plan_dimensions_text, render_amount, s, side_name, usage,
    verify_confirm_plan, write_post_plan,
};

pub(super) type PriorEntries = BTreeMap<VId, Entry>;

/// Existing immutable entries win on retries: rebuilding an intent can give
/// its private fields fresh seal salts without changing its semantic request.
/// Otherwise only an earlier member can supply a target. No forward lookup or
/// unchecked digest supplied by the caller is accepted here.
pub(super) fn target_entry(
    book: &mut Book,
    capability: &Capability,
    earlier: &PriorEntries,
    vid: VId,
) -> Result<Option<Entry>, Fail> {
    if capability.branch().is_some()
        && let Some(entry) = earlier.get(&vid)
    {
        return Ok(Some(entry.clone()));
    }
    Ok(book
        .read_posting_target(capability, vid)??
        .or_else(|| earlier.get(&vid).cloned()))
}

pub(super) fn proposal_vid(proposal: &EntryPayload) -> Result<VId, Fail> {
    fa_journal::rows::proposal_vid(proposal).ok_or_else(|| {
        usage(
            "batch member has no identity target",
            "check reverses or resolves",
        )
    })
}

/// The entries the draft `name` holds, by the vid each will have.
pub(crate) fn staged_entries(
    book: &mut Book,
    capability: &Capability,
    name: &str,
) -> Result<Vec<(VId, Entry)>, Fail> {
    book.draft_entries(capability, name)??
        .into_iter()
        .map(|entry| Ok((entry_vid(&entry)?, entry)))
        .collect()
}

fn entry_vid(entry: &Entry) -> Result<VId, Fail> {
    proposal_vid(&entry.proposal)
}

/// Immutable entry identities a posting must resolve on its branch.
pub(super) fn dependency_targets(doc: &Json) -> Result<Vec<VId>, Fail> {
    let mut targets = Vec::new();
    for field in [
        "reverses",
        "resolves",
        "reclassifies",
        "revises",
        "restates",
    ] {
        if let Some(target) = doc.get(field).and_then(Json::as_str) {
            targets.push(parse_vid(target, field)?);
        }
    }
    if let Some(legs) = doc.get("legs").and_then(Json::as_arr) {
        for leg in legs {
            if let Some(settles) = leg.get("settles").and_then(Json::as_arr) {
                for settlement in settles {
                    if let Some(target) = settlement.get("entry").and_then(Json::as_str) {
                        targets.push(parse_vid(target, "settles.entry")?);
                    }
                }
            }
        }
    }
    Ok(targets)
}

/// Resolve unpublished targets from the owner's retained reviewed entries.
/// A capped request's original amount is not its admitted Entry: only the
/// retained native entries supply digests and legs for dependent requests.
/// Those targets survive discard or availability drift for exact retries;
/// the kernel still revalidates the complete draft before any new append.
/// Published targets need no draft lookup, preserving post-promotion retries.
pub(super) fn draft_entries(
    book: &mut Book,
    capability: &Capability,
    name: &str,
    doc: &Json,
) -> Result<PriorEntries, Fail> {
    let targets = dependency_targets(doc)?;
    if targets.is_empty() {
        return Ok(PriorEntries::new());
    }
    if capability.branch().is_some() {
        // The native retained-entry reader admits this exact draft and owner
        // before observing its members, including unchanged retries after
        // closure. It grants no general read or another draft's history.
        let mut earlier = PriorEntries::new();
        for entry in book.draft_entries(capability, name)?? {
            let vid = entry_vid(&entry)?;
            if earlier.insert(vid, entry).is_some() {
                return Err(Fail::Internal(
                    "a retained draft repeats an entry identity".into(),
                ));
            }
        }
        return Ok(earlier);
    }
    fa_policy::require(
        capability,
        fa_policy::Op::Post,
        "preparing a draft dependency",
    )
    .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.admit_current(capability)??;
    for target in targets {
        if book.read_posting_target(capability, target)??.is_none() {
            let mut earlier = PriorEntries::new();
            for entry in book.draft_entries(capability, name)?? {
                let vid = entry_vid(&entry)?;
                if earlier.insert(vid, entry).is_some() {
                    return Err(Fail::Internal(
                        "a retained draft repeats an entry identity".into(),
                    ));
                }
            }
            return Ok(earlier);
        }
    }
    Ok(PriorEntries::new())
}

pub(super) fn remember(earlier: &mut PriorEntries, intent: &PostIntent) -> Result<(), Fail> {
    let entry = intent
        .proposal()
        .clone()
        .seal(intent.approvals().to_vec(), None)
        .map_err(|error| usage(format!("batch member: {error}"), "check the member intent"))?;
    let vid = entry_vid(&entry)?;
    if earlier.insert(vid, entry).is_some() {
        return Err(usage(
            format!(
                "two batch members target the same entry identity {:032x}",
                vid.0
            ),
            "give ordinary members distinct keys and reverse or resolve each target only once",
        ));
    }
    Ok(())
}

fn releases(entry: &Entry) -> bool {
    matches!(
        entry
            .proposal
            .pending
            .as_ref()
            .and_then(|p| p.disposition.as_ref()),
        Some(Disposition::Voids)
    ) || matches!(
        entry.proposal.control,
        Some(ControlPayload::ReservationRelease)
    )
}

/// Success is emitted only after the entire ordered append committed. One
/// ordinary draft_planned event per member preserves the existing robot
/// schema; all members name the same atomic Plan control and preview.
pub(super) fn emit_draft(
    out: &Out,
    book: &Book,
    name: &str,
    batch: &fa::PostBatch,
    planned: &fa_journal::DraftPlanned,
) -> Result<(), Fail> {
    emit_draft_members(out, book, name, batch.members(), planned, "atomic batch")
}

/// The kernel has already admitted the complete operation. Ordinary batches
/// and native correction pairs share the existing per-entry robot contract.
pub(super) fn emit_draft_members(
    out: &Out,
    book: &Book,
    name: &str,
    members: &[PostIntent],
    planned: &fa_journal::DraftPlanned,
    operation: &str,
) -> Result<(), Fail> {
    out.at_write(
        book,
        planned.recorded.recorded_at,
        planned.recorded.already_recorded,
    )?;
    let preview = planned.plan.as_ref();
    let start = preview
        .map(|preview| {
            preview
                .members()
                .len()
                .checked_sub(members.len())
                .ok_or_else(|| {
                    Fail::Internal("a draft batch preview omits appended members".into())
                })
        })
        .transpose()?;
    let digest = preview
        .map(|preview| {
            preview
                .digest()
                .map(|digest| hex(&digest))
                .map_err(|error| {
                    Fail::Internal(format!("encode the ordered draft preview: {error}"))
                })
        })
        .transpose()?;
    // Thousands of members do not each repeat what was said of the batch. The
    // last line carries it, where the MCP server reads a call's warnings.
    let mut warnings = out.swap_warnings(Vec::new());
    for (index, intent) in members.iter().enumerate() {
        if index + 1 == members.len() {
            out.swap_warnings(std::mem::take(&mut warnings));
        }
        let entry = proposal_vid(intent.proposal())?;
        let member = preview
            .zip(start)
            .map(|(preview, start)| &preview.members()[start + index]);
        let mut fields = super::draft_record_fields(name, &planned.recorded);
        fields.push(("entry", s(format!("{:032x}", entry.0))));
        fields.push(("plan_digest", digest.as_ref().map_or(Json::Null, s)));
        fields.push((
            "proposal_digest",
            member.map_or(Json::Null, |member| s(hex(&member.entry.proposal_digest))),
        ));
        fields.push(("requested", Json::Null));
        fields.push(("moved", Json::Null));
        out.event(
            "draft_planned",
            fields,
            &format!(
                "draft {name}: {operation} member {index}, entry {:032x} on promotion{}",
                entry.0,
                if planned.recorded.already_recorded {
                    "; already planned"
                } else {
                    ""
                }
            ),
        );
    }
    Ok(())
}

/// One leg as a plan or a review of several entries shows it, with its lines
/// for `human`. Its value in the book's own currency and the items it settles
/// are part of what a person approves. `account` is the code, where the reader
/// may know it.
pub(super) fn member_leg(
    book: &Book,
    (ordinal, leg): (usize, &LegPayload),
    account: Option<&str>,
    human: &mut String,
) -> Result<Json, Fail> {
    let units = &book.context().units;
    let account_vid = format!("{:032x}", leg.account_ref.0);
    let account = account.unwrap_or(&account_vid);
    let amount = render_amount(leg.amount, units)?;
    let value = leg
        .base_amount
        .map(|value| render_amount(value, units))
        .transpose()?;
    human.push_str(&format!("\n  {} {account} {amount}", side_name(leg.side)));
    if let Some(value) = value.as_ref().filter(|value| **value != amount) {
        human.push_str(&format!(" = {value}"));
    }
    human.push_str(&plan_dimensions_text(&leg.dimension_set));
    let mut settlements = Vec::new();
    for settlement in &leg.settles {
        let amount = render_amount(settlement.amount, units)?;
        human.push_str(&format!(
            "\n    applies {amount} to {:032x}:{}",
            settlement.target.vid.0, settlement.ordinal
        ));
        settlements.push(obj(vec![
            ("entry", s(format!("{:032x}", settlement.target.vid.0))),
            ("entry_digest", s(hex(&settlement.target.entry_digest))),
            ("ordinal", Json::Int(i128::from(settlement.ordinal))),
            ("amount", s(amount)),
        ]));
    }
    Ok(obj(vec![
        ("ordinal", Json::Int(ordinal as i128)),
        ("account", s(account)),
        ("account_vid", s(&account_vid)),
        ("side", s(side_name(leg.side))),
        ("amount", s(amount)),
        ("base_amount", value.map_or(Json::Null, s)),
        ("settles", Json::Arr(settlements)),
        ("dimensions", plan_dimensions_json(&leg.dimension_set)),
    ]))
}

pub(crate) fn emit(
    out: &Out,
    book: &Book,
    files: &Files,
    args: &Args,
    plan: &BatchPlan,
    capability: &Capability,
) -> Result<(), Fail> {
    let encode = |error| Fail::Internal(format!("encode admitted batch plan: {error}"));
    let bytes = plan.canonical_bytes().map_err(encode)?;
    let plan_digest = hex(&plan.digest().map_err(encode)?);
    let certificate_digest = hex(&plan.certificate_digest().map_err(encode)?);
    let certificate = plan.certificate();
    let automatic = plan.batch().automatic_event();
    let embedded_reader;
    let reader = if out.is_bound() {
        capability
    } else {
        embedded_reader = Capability::embedded(capability.holder(), &["read"])
            .map_err(|e| Fail::Internal(format!("the embedded read capability: {e}")))?;
        &embedded_reader
    };
    let accounts: BTreeMap<_, _> = match book.accounts(reader)? {
        Ok(rows) => rows.into_iter().map(|a| (a.vid, a)).collect(),
        Err(_) if capability.holds(fa_policy::Op::Post) => BTreeMap::new(),
        Err(refusal) => return Err(refusal.into()),
    };
    let reasons = ReasonCodes::embedded().map_err(|error| Fail::Internal(error.to_string()))?;
    let mut members = Vec::new();
    let mut human = format!(
        "Planned {} entries atomically at sequence {}; nothing was written.\nCertificate {certificate_digest}",
        plan.prepared_entries().len(),
        certificate.snapshot_seq.0
    );
    if let Some(event) = automatic {
        human.push_str(&format!(
            "\nComplete active rule set for event {:032x}; every matching rule is included.",
            event.0,
        ));
    }
    for (index, ((intent, entry), period)) in plan
        .batch()
        .members()
        .iter()
        .zip(plan.prepared_entries())
        .zip(plan.periods())
        .enumerate()
    {
        let proposal = &entry.proposal;
        let reverse_on = fa_journal::schedule::auto_reverse(proposal)
            .map_err(|error| Fail::Internal(format!("admitted batch reversal schedule: {error}")))?
            .map(|(date, _)| date);
        let vid = entry_vid(entry)?;
        human.push_str(&format!(
            "\n{index}: {} {:032x}, effective {} in {period}:",
            proposal.class.name().unwrap_or("?"),
            vid.0,
            proposal.effective_date
        ));
        let mut legs = Vec::new();
        for (ordinal, leg) in proposal.legs.iter().enumerate() {
            let code = accounts.get(&leg.account_ref).map(|a| a.code.as_str());
            legs.push(member_leg(book, (ordinal, leg), code, &mut human)?);
        }
        let derivation = match &proposal.origin {
            EntryOrigin::Rule {
                rule_version_oid,
                event_ref,
                inputs_digest,
            } => {
                human.push_str(&format!(
                    "\n  Rule {} over event {:032x}",
                    hex(&rule_version_oid.0),
                    event_ref.0,
                ));
                obj(vec![
                    ("ir_digest", s(hex(&rule_version_oid.0))),
                    ("event", s(format!("{:032x}", event_ref.0))),
                    ("inputs_digest", s(hex(inputs_digest))),
                ])
            }
            _ => Json::Null,
        };
        if let Some(date) = reverse_on {
            human.push_str(&format!(
                "\n  Scheduled exact reversal on {}",
                date.render()
            ));
        }
        let pending = proposal.pending.as_ref();
        members.push(obj(vec![
            ("index", Json::Int(index as i128)),
            ("vid", s(format!("{:032x}", vid.0))),
            ("class", s(proposal.class.name().unwrap_or("?"))),
            ("derivation", derivation),
            ("effective_date", s(proposal.effective_date.render())),
            (
                "reverse_on",
                reverse_on.map_or(Json::Null, |date| s(date.render())),
            ),
            ("period", s(period)),
            ("idempotency_key", s(hex(&proposal.idempotency_key))),
            ("intent_digest", s(hex(&intent.digest().map_err(encode)?))),
            ("proposal_digest", s(hex(&entry.proposal_digest))),
            ("entry_digest", s(hex(&entry.entry_digest))),
            ("legs", Json::Arr(legs)),
            (
                "resolves",
                pending
                    .and_then(|p| p.resolution_of)
                    .map_or(Json::Null, |target| s(format!("{:032x}", target.vid.0))),
            ),
            (
                "disposition",
                pending
                    .and_then(|p| p.disposition.as_ref())
                    .map_or(Json::Null, |d| {
                        s(match d {
                            Disposition::Posts { .. } => "posts",
                            Disposition::Voids => "voids",
                            Disposition::Expires { .. } => "expires",
                        })
                    }),
            ),
            (
                "supersedes",
                Json::Arr(
                    proposal
                        .supersession
                        .iter()
                        .map(|link| lineage_json(link, &reasons))
                        .collect(),
                ),
            ),
            ("evidence", super::plan_commit::evidence_heads(proposal)),
            ("approvals", Json::Int(entry.approvals.len() as i128)),
        ]));
    }

    let rehearsal = out.is_bound_agent();
    let bound_release = !out.can_confirm() && plan.prepared_entries().iter().any(releases);
    let command = if !out.can_confirm() {
        "fa_post_commit_plan".to_string()
    } else if out.is_bound() {
        super::operator_command(
            args,
            &format!(
                "commit --plan {}",
                super::quoted_argument(args.flag("--plan-out").unwrap_or("-"))
            ),
        )
    } else {
        let quote = |word: &str| format!("'{}'", word.replace('\'', "'\\''"));
        let mut command = format!(
            "fa commit --plan {}",
            quote(args.flag("--plan-out").unwrap_or("-"))
        );
        for flag in ["--book", "--keys", "--as"] {
            if let Some(value) = args.flag(flag) {
                command.push_str(&format!(" {flag} {}", quote(value)));
            }
        }
        command.push_str(&super::commit_grants(capability));
        command.push_str(" --json");
        command
    };
    let actions = if rehearsal || bound_release {
        let warning = if rehearsal && automatic.is_some() {
            "This Agent-profile rule batch is a rehearsal and cannot commit to trunk (FA-REF-013). A Human holding read and post must independently prepare the complete event derivation with --dry-run, review the new batch plan, and commit it under that same capability."
        } else if rehearsal && args.positional.as_slice() == ["schedule", "recognize"] {
            "This Agent-profile service plan is a rehearsal (FA-REF-013). A Human with read and post must run schedule recognize --dry-run against the current funding balance, review the new plan and commit it with the same authority."
        } else if rehearsal {
            "This Agent-profile batch is a rehearsal and cannot commit to trunk (FA-REF-013). Append the complete batch with --draft <name>; another authorized principal reviews and promotes the draft."
        } else {
            "MCP cannot confirm a batch that releases a reservation. Ask the operator to independently prepare, review and confirm the complete batch."
        };
        out.warn(warning);
        human.push_str(&format!("\n{warning}"));
        Vec::new()
    } else {
        human.push_str(&format!("\nReview every member, then {command}"));
        vec![(command, if out.is_bound() && out.can_confirm() {
            super::OPERATOR_PLAN_GUIDANCE
        } else {
            "commit the complete artifact with the same independently supplied capability; forward data.bytes when the input is stdin"
        }.into())]
    };
    human.push_str(
        "\nAny intervening book publication requires a fresh plan before its first commit.",
    );
    let encoded = hex(&bytes);
    if let Some(path) = args.flag("--plan-out") {
        write_post_plan(files, path, &bytes)?;
    } else {
        human.push_str(&format!(
            "\nComplete canonical plan bytes (hex):\n{encoded}"
        ));
    }
    out.at_prefix(book, certificate.snapshot_seq);
    out.event_with_actions(
        "batch_plan",
        vec![
            (
                "intent_kind",
                s(if automatic.is_some() {
                    "AutomaticRules"
                } else {
                    "PostBatch"
                }),
            ),
            ("idempotency_key", s(hex(plan.batch().idempotency_key()))),
            ("principal", s(format!("{:032x}", certificate.principal.0))),
            ("intent_digest", s(hex(&certificate.intent_digest))),
            ("prepared_digest", s(hex(&certificate.prepared_digest))),
            ("effects_digest", s(hex(&certificate.effects_digest))),
            (
                "snapshot_seq",
                Json::Int(i128::from(certificate.snapshot_seq.0)),
            ),
            (
                "security_policy_epoch",
                Json::Int(i128::from(certificate.security_policy_epoch)),
            ),
            (
                "expires_at",
                certificate
                    .expires_at
                    .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
            ),
            (
                "capability_commitment",
                s(hex(&certificate.capability_commitment)),
            ),
            ("certificate_digest", s(certificate_digest)),
            ("plan_digest", s(plan_digest)),
            ("members", Json::Arr(members)),
            ("bytes", s(encoded)),
            ("file", args.flag("--plan-out").map_or(Json::Null, s)),
            (
                "scope",
                s(if automatic.is_some() {
                    "same-snapshot-automatic-rules"
                } else {
                    "same-snapshot-batch"
                }),
            ),
            ("authority", s(out.authority_posture())),
        ],
        &human,
        &actions,
    );
    Ok(())
}

pub(super) fn commit(ctx: &mut Ctx<'_>, args: &Args, plan: BatchPlan) -> Result<(), Fail> {
    // A portable artifact cannot grant the bound host independent dangerous-
    // operation confirmation. Inspect every member before opening the book.
    for entry in plan.prepared_entries() {
        if !ctx.out.can_confirm() && releases(entry) {
            gate(&ctx.out, args, "resolve", None, &Condition::Voids)?;
        }
        if entry.proposal.class == EntryClass::CLOSING {
            gate(
                &ctx.out,
                args,
                "close",
                Some("year-end"),
                &Condition::Always,
            )?;
        }
    }
    let encode = |error| {
        usage(
            format!("batch plan: {error}"),
            "pass the unchanged artifact from --dry-run",
        )
    };
    let plan_digest = hex(&plan.digest().map_err(encode)?);
    let certificate_digest = hex(&plan.certificate_digest().map_err(encode)?);
    verify_confirm_plan(args, &certificate_digest, "batch plan")?;
    let proposals: Vec<_> = plan
        .prepared_entries()
        .iter()
        .map(|entry| &entry.proposal)
        .collect();
    let timeouts: Vec<_> = proposals
        .iter()
        .copied()
        .map(super::plan_commit::timeout_of)
        .collect();
    let classes: Vec<_> = plan
        .prepared_entries()
        .iter()
        .map(|entry| entry.proposal.class)
        .collect();
    let capability = ctx.capability(args, &["post"])?;
    // Checks the clock record a timed hold counts from (fa-o9b7).
    let clock = ctx.capability(args, &["post", "read"])?;
    let time_recorded = ctx.time_already_recorded();
    let mut book = ctx.books.open_admitted(args, |book| {
        // Match `fa_journal::batch::authorize_plan_batch`: refuse Agents on
        // trunk, missing `post`, wrong-book, and scoped tokens before stamping
        // coordinates, while permitting `requires_dry_run` tokens committing
        // their own verified batch plan certificate.
        fa_policy::admit_for_post(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::Post,
                book: book.context().book_id,
                legs: &[],
            },
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        Ok(())
    })?;
    super::plan_commit::saved_plan_clock(
        &mut book,
        &ctx.out,
        args,
        time_recorded,
        &clock,
        &proposals,
    )?;
    super::posting::warn_of_similar_planned(&ctx.out, &book, &proposals, &clock, &[])?;
    let posted = match book.commit_batch_plan(plan.clone(), &capability)? {
        Ok(posted) => posted,
        Err(refusal) if refusal.code == fa_journal::refusal::code::PLAN_INVALIDATED => {
            let replanned = match book.replan_batch(&plan, &capability)? {
                Ok(replanned) => {
                    let planned: Vec<_> = replanned
                        .plan
                        .prepared_entries()
                        .iter()
                        .map(|entry| &entry.proposal)
                        .collect();
                    match super::posting::similar_to_replanned(&ctx.out, &book, &planned, &clock)? {
                        Some(similar) => Err(similar),
                        None => Ok(super::fresh_batch(replanned)?),
                    }
                }
                Err(replan) => Err(replan),
            };
            return Err(super::stale_plan(refusal, replanned, &ctx.out, args));
        }
        Err(refusal) => return Err(refusal.into()),
    };
    let reader = super::plan_commit::display_reader(&ctx.out, &capability)?;
    let members = posted
        .entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let (deadline, deadline_utc_ns) = super::plan_commit::hold_deadline(
                &book,
                &reader,
                timeouts.get(index).copied().flatten(),
                posted.recorded_at,
            )?;
            Ok(obj(vec![
                ("index", Json::Int(index as i128)),
                ("vid", s(format!("{:032x}", entry.vid.0))),
                ("entry_digest", s(hex(&entry.entry_digest))),
                (
                    "class",
                    classes
                        .get(index)
                        .and_then(|class| class.name())
                        .map_or(Json::Null, s),
                ),
                ("period", posted.periods.get(index).map_or(Json::Null, s)),
                ("deadline", deadline),
                ("deadline_utc_ns", deadline_utc_ns),
            ]))
        })
        .collect::<Result<Vec<Json>, Fail>>()?;
    ctx.out
        .at_write(&book, posted.recorded_at, posted.already_recorded)?;
    super::document_claim::note_repeated_batch(&ctx.out, &book, &capability, &posted)?;
    ctx.out.event(
        "batch_plan_committed",
        vec![
            ("outcome", s(format!("{:032x}", posted.outcome.0))),
            ("recorded_at", Json::Int(i128::from(posted.recorded_at.0))),
            ("already_recorded", Json::Bool(posted.already_recorded)),
            ("members", Json::Arr(members)),
            ("plan_digest", s(plan_digest)),
            ("certificate_digest", s(certificate_digest)),
        ],
        &format!(
            "{} atomic batch at sequence {}: {} entries, outcome {:032x}",
            if posted.already_recorded {
                "Already committed"
            } else {
                "Committed"
            },
            posted.recorded_at.0,
            posted.entries.len(),
            posted.outcome.0
        ),
    );
    Ok(())
}
