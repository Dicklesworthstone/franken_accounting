//! `fa explain balance|entry|lineage|evidence|refusal|period|register`
//! (plan §9, §15.3, Appendix D).

use fa::{BookError, ReportOutput, ReportSelection, TrialBalanceSelection};
use fa_model::{AccountType, Disposition, Id128, account_vid};
use fa_money::{Amount, Side};
use fa_policy::Capability;
use fa_registry::reason_codes::ReasonCodes;
use fa_time::PeriodState;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::diff::entry_date;
use crate::json::{Json, obj, s};
use crate::notary;

use super::events_search::event_summary_json;
use super::{
    BookRef, BookSource, Ctx, Fail, Out, RecordedSeqCheck, Rendering, admit_direct_certification,
    check_recorded_seq_not_future, emit_rendering, hex, kind_name, known_at_read_flag,
    lineage_json, prepare_native_certificate_history, registered_unit_code,
    registered_unit_spelling, reject_future_whole_book_prefix, render_amount, render_ir,
    render_request, side_name, statement_render_fail, unhandled, unit_format_specs,
    units_at_known_at, usage, write_rendering,
};

/// `fa explain balance|entry|lineage|evidence|refusal|period|register ...`.
pub(crate) fn explain_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let sub = args.positional.get(1).map(String::as_str);
    if args.switch("--summary") || args.flag("--offset").is_some() {
        let usage_line = "fa explain balance ACCOUNT --period PERIOD --summary --json [--offset N --as-known-at SEQ]";
        if sub != Some("balance") || !args.switch("--summary") || !ctx.out.json {
            return Err(usage(
                "contribution pages require explain balance --summary in robot mode",
                usage_line,
            ));
        }
        if args.switch("--certify")
            || args.flag("--certificate-out").is_some()
            || args.flag("--branch").is_some_and(|v| v != "trunk")
        {
            return Err(usage(
                "pages cover every unit of one trunk balance. For certification or a branch omit --summary and --offset",
                usage_line,
            ));
        }
        if args.flag_all("--offset").len() > 1
            || args.flag_all("--as-known-at").len() > 1
            || (args.flag("--offset").is_some()
                && (!args
                    .flag("--as-known-at")
                    .is_some_and(|seq| seq.parse::<u64>().is_ok())
                    || crate::issuance::view_flag(args).is_some()))
        {
            return Err(usage(
                "a continuation needs one numeric --as-known-at from the first page and one --offset",
                usage_line,
            ));
        }
    }
    match sub {
        Some("balance") => explain_balance_cmd(ctx, args),
        Some("entry") => explain_entry_cmd(ctx, args),
        Some("lineage") => explain_lineage_cmd(ctx, args),
        Some("evidence") => explain_evidence_cmd(ctx, args),
        Some("refusal") => explain_refusal_cmd(ctx, args),
        Some("period") => explain_period_cmd(ctx, args),
        Some("register") => explain_register_cmd(ctx, args),
        other => Err(unhandled("explain", other)),
    }
}

fn parse_entry_target(raw: &str, example: &str) -> Result<VId, Fail> {
    let clean = raw.strip_prefix("E:").unwrap_or(raw);
    if clean.len() != 32 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(usage(
            format!("`{raw}` is not a 32-hex entry vid (or E:<32-hex>)"),
            example,
        ));
    }
    let id = u128::from_str_radix(clean, 16)
        .map_err(|_| usage(format!("`{raw}` is not a 32-hex entry vid"), example))?;
    Ok(VId(id))
}

fn explain_admissibility_cell_json(
    class_name: &str,
    state: PeriodState,
    decision: &fa_registry::Decision,
) -> Json {
    let (admitted, required_capability, min_approvers) = match decision {
        fa_registry::Decision::Admit => (true, Some("post"), 0i128),
        fa_registry::Decision::With { op, approvals } => {
            (true, Some(op.as_str()), i128::from(*approvals))
        }
        fa_registry::Decision::Refuse => (false, None, 0i128),
    };
    let requires_case_id = class_name == "PriorPeriodRestatement";
    let requires_reason_code = matches!(
        class_name,
        "Adjusting" | "Reversal" | "Reclass" | "PriorPeriodRestatement"
    ) || matches!(
        state,
        PeriodState::SoftClosed | PeriodState::Closed | PeriodState::Locked
    );
    obj(vec![
        ("entry_class", s(class_name)),
        ("period_state", s(state.name())),
        ("admitted", Json::Bool(admitted)),
        (
            "required_capability",
            required_capability.map_or(Json::Null, s),
        ),
        ("requires_case_id", Json::Bool(requires_case_id)),
        ("requires_reason_code", Json::Bool(requires_reason_code)),
        ("min_approvers", Json::Int(min_approvers)),
    ])
}

/// Both reads traverse related entries whose periods are unknown until read.
/// Admit the selected whole-book prefix before stamping or recording access.
/// A draft or scenario has its own frontier after materialization.
fn open_entry_prefix<'a>(
    books: &'a mut BookSource<'_>,
    args: &Args,
    out: &Out,
    who: VId,
    cap: &Capability,
) -> Result<(BookRef<'a>, CommitSeq), Fail> {
    let mut admitted = None;
    let book = books.open_admitted_unstamped(args, |book| {
        let scope = book.read_scope(who, cap)??;
        let (requested, _) = known_at_read_flag(args, book, out, cap)?;
        admitted = Some(scope.admit_whole_book(requested)??);
        reject_future_whole_book_prefix(book, cap, requested)?;
        Ok(())
    })?;
    let at = if matches!(&book, BookRef::Replay { .. }) {
        book.read_scope(who, cap)??.admit_whole_book(None)??
    } else {
        admitted.ok_or_else(|| Fail::Internal("missing admitted entry prefix".into()))?
    };
    out.at_prefix(&book, at);
    Ok((book, at))
}

/// Only typed identities enter these commands. Never interpolate labels,
/// third-party text or a branch name. Branch replays cannot be pinned with
/// --as-known-at, so never suggest a trunk command for a branch result.
pub(crate) fn entry_action(subject: &str, vid: VId, at: CommitSeq, why: &str) -> (String, String) {
    (
        format!(
            "fa explain {subject} E:{:032x} --as-known-at {} --json",
            vid.0, at.0
        ),
        why.into(),
    )
}

fn explain_entry_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    let example = "fa explain entry <vid|E:vid> [--as-known-at HEAD|<seq>|<RFC3339>] --book <dir>";
    let raw = args
        .positional
        .get(2)
        .ok_or_else(|| usage("explain entry needs an entry vid (32 hex)", example))?;
    if let Some(extra) = args.positional.get(3) {
        return Err(usage(format!("unexpected argument `{extra}`"), example));
    }
    let vid = parse_entry_target(raw, example)?;
    let who = ctx.principal(args);
    let read_cap = ctx.capability(args, &["read"])?;
    let (book, at) = open_entry_prefix(&mut ctx.books, args, out, who, &read_cap)?;
    let scope = book.read_scope(who, &read_cap)??;
    let (entry, recorded_at) = scope.read_entry(vid, Some(at))??.ok_or_else(|| {
        usage(
            format!("no entry {:032x} at sequence {}", vid.0, at.0),
            "pass a contributions[].entry from `fa explain balance` at the same book, branch and sequence",
        )
    })?;
    // Only a posting takes its period from its date. A control has the one it
    // names, or none (plan §7.1), as in `fa diff`.
    let period = if entry.proposal.class.is_control() {
        let named = entry.proposal.effective_period.as_ref();
        named.map(|period| period.code.clone())
    } else {
        fa_registers::entry_period(book.context(), &entry).ok()
    };
    if let Some(p) = &period {
        out.effective(format!("period:{p}"));
    }
    let accounts: std::collections::BTreeMap<VId, fa_journal::AccountRow> = scope
        .accounts_at(at)??
        .into_iter()
        .map(|a| (a.vid, a))
        .collect();
    let units = units_at_known_at(&book, at);
    let units = units.as_ref();
    let seal_key = &book.context().seal_key;
    let reasons =
        ReasonCodes::embedded().map_err(|e| Fail::Internal(format!("reason_codes.toml: {e}")))?;
    let vid_hex = format!("{:032x}", vid.0);
    let description = untrusted_text_json(
        entry
            .proposal
            .description
            .open(seal_key, fa_model::limits::MAX_DESCRIPTION_BYTES)
            .ok(),
        format!("E:{vid_hex}"),
    );
    let mut legs = Vec::with_capacity(entry.proposal.legs.len());
    for (idx, leg) in entry.proposal.legs.iter().enumerate() {
        let (acc_code, acc_name) = match accounts.get(&leg.account_ref) {
            Some(row) => (row.code.as_str(), row.name.as_str()),
            None => ("?", "?"),
        };
        let memo = untrusted_text_json(
            leg.memo
                .as_ref()
                .and_then(|m| m.open(seal_key, fa_model::limits::MAX_MEMO_BYTES).ok()),
            format!("E:{vid_hex}:L{idx}"),
        );
        legs.push(obj(vec![
            ("ordinal", Json::Int(idx as i128)),
            ("side", s(side_name(leg.side))),
            ("account", s(acc_code)),
            ("account_vid", s(format!("{:032x}", leg.account_ref.0))),
            ("account_name", s(acc_name)),
            ("amount", s(render_amount(leg.amount, units)?)),
            ("memo", memo),
        ]));
    }
    let resolves = entry
        .proposal
        .pending
        .as_ref()
        .and_then(|pending| pending.resolution_of.as_ref())
        .map(|target| format!("{:032x}", target.vid.0));
    let disposition = entry
        .proposal
        .pending
        .as_ref()
        .and_then(|pending| pending.disposition.as_ref())
        .map(|d| match d {
            Disposition::Posts { .. } => "posts",
            Disposition::Voids => "voids",
            Disposition::Expires { .. } => "expires",
        });
    let supersedes: Vec<Json> = entry
        .proposal
        .supersession
        .iter()
        .map(|l| lineage_json(l, &reasons))
        .collect();
    let superseded_by: Vec<Json> = scope
        .superseded_by_at(vid, at)??
        .iter()
        .map(|l| lineage_json(l, &reasons))
        .collect();
    let evidence: Vec<Json> = entry
        .proposal
        .evidence
        .iter()
        .map(|e| {
            obj(vec![
                ("document_oid", s(hex(&e.document_oid.0))),
                ("doc_commit", s(hex(&e.doc_commit))),
                ("role", Json::Int(i128::from(e.role))),
            ])
        })
        .collect();
    let cited_event = match entry.proposal.cited_event() {
        Some((ev_vid, _)) => match scope.rea_snapshot(Some(at))? {
            Ok(rea) => rea
                .events
                .get(&ev_vid)
                .map_or(Json::Null, |event| event_summary_json(event, &rea)),
            Err(_) => Json::Null,
        },
        None => Json::Null,
    };
    let class_name = entry.proposal.class.name().unwrap_or("?");
    let human = format!(
        "entry {:032x} · {class_name} {} ({}) · recorded at {} · {} leg(s) · {} approval(s)",
        vid.0,
        entry_date(entry.proposal.class, entry.proposal.effective_date).map_or_else(
            || "without a date".to_owned(),
            |date| format!("effective {date}")
        ),
        period.as_deref().unwrap_or("book-scoped"),
        recorded_at.0,
        entry.proposal.legs.len(),
        entry.approvals.len()
    );
    let mut actions = Vec::new();
    if !matches!(&book, BookRef::Replay { .. }) {
        actions.push(entry_action(
            "lineage",
            vid,
            at,
            "Trace corrections and their net effect at this prefix.",
        ));
        if fa_policy::reach(&read_cap, &fa_policy::Reach::whole_book(true), None).is_ok() {
            actions.push((
                format!("fa explain evidence E:{vid_hex} --json"),
                "Compare the original citations with current evidence at HEAD, including later reviews and supplements.".into(),
            ));
        }
    }
    out.event_with_actions(
        "entry_explained",
        vec![
            ("vid", s(vid_hex)),
            ("entry_digest", s(hex(&entry.entry_digest))),
            ("proposal_digest", s(hex(&entry.proposal_digest))),
            ("class", s(class_name)),
            ("effective_date", s(entry.proposal.effective_date.render())),
            ("period", period.as_deref().map_or(Json::Null, s)),
            ("recorded_at", Json::Int(i128::from(recorded_at.0))),
            (
                "principal",
                s(format!("{:032x}", entry.proposal.principal_ref.0)),
            ),
            ("description", description),
            ("approvals", Json::Int(entry.approvals.len() as i128)),
            ("resolves", resolves.as_deref().map_or(Json::Null, s)),
            ("disposition", disposition.map_or(Json::Null, s)),
            ("legs", Json::Arr(legs)),
            ("supersedes", Json::Arr(supersedes)),
            ("superseded_by", Json::Arr(superseded_by)),
            ("evidence", Json::Arr(evidence)),
            ("cited_event", cited_event),
        ],
        &human,
        &actions,
    );
    Ok(())
}

fn explain_lineage_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    let example = "fa explain lineage <vid|E:vid> [--as-known-at HEAD|<seq>] [--render md | --render svg --out <new-file>] --book <dir>";
    let render_req = render_request(args, example)?;
    if let Some(req) = render_req.as_ref()
        && (req.fmd_bin.is_some()
            || !matches!(
                req.format,
                fa::StatementRenderFormat::Markdown | fa::StatementRenderFormat::Svg
            ))
    {
        return Err(usage(
            "`fa explain lineage --render` renders Markdown (`md`) or SVG (`svg`) exhibits without --fmd-bin",
            example,
        ));
    }
    let raw = args
        .positional
        .get(2)
        .ok_or_else(|| usage("explain lineage needs an entry vid (32 hex)", example))?;
    if let Some(extra) = args.positional.get(3) {
        return Err(usage(format!("unexpected argument `{extra}`"), example));
    }
    let vid = parse_entry_target(raw, example)?;
    let who = ctx.principal(args);
    let read_cap = ctx.capability(args, &["read"])?;
    let (book, seq) = open_entry_prefix(&mut ctx.books, args, out, who, &read_cap)?;
    let report = book
        .explain_entry_lineage(&read_cap, vid, Some(seq))??
        .ok_or_else(|| {
            usage(
                format!("no entry {:032x} in this book", vid.0),
                "pass a committed entry vid from `fa post` or `fa explain balance`",
            )
        })?;
    let scope = book.read_scope(who, &read_cap)??;
    let accounts: std::collections::BTreeMap<VId, fa_journal::AccountRow> = scope
        .accounts_at(seq)??
        .into_iter()
        .map(|a| (a.vid, a))
        .collect();
    let units = units_at_known_at(&book, seq);
    let units = units.as_ref();
    let reasons =
        ReasonCodes::embedded().map_err(|e| Fail::Internal(format!("reason_codes.toml: {e}")))?;
    let steps: Vec<Json> = report
        .entries
        .iter()
        .map(|st| {
            let supersedes: Vec<Json> = st
                .supersedes
                .iter()
                .map(|sup| {
                    let reason = reasons
                        .get("supersession", sup.reason_code)
                        .map(|r| r.name.as_str());
                    obj(vec![
                        ("target", s(format!("{:032x}", sup.target_vid.0))),
                        ("kind", s(format!("{:?}", sup.kind))),
                        ("netting_law", s(sup.netting_law.as_str())),
                        ("reason_code", Json::Int(i128::from(sup.reason_code))),
                        ("reason", reason.map_or(Json::Null, s)),
                    ])
                })
                .collect();
            obj(vec![
                ("entry", s(format!("{:032x}", st.vid.0))),
                ("entry_digest", s(hex(&st.entry_digest))),
                ("class", s(st.class.name().unwrap_or("?"))),
                ("effective_date", s(st.effective_date.render())),
                ("recorded_at", Json::Int(i128::from(st.recorded_at.0))),
                ("live", Json::Bool(st.live)),
                ("reverses_reversal", Json::Bool(st.reverses_reversal)),
                ("supersedes", Json::Arr(supersedes)),
            ])
        })
        .collect();
    let mut listed: Vec<String> = report
        .entries
        .iter()
        .map(|st| {
            let mut line = format!(
                "  {:032x}  seq {:>6}  {:<14} {:<10}  {}",
                st.vid.0,
                st.recorded_at.0,
                st.class.name().unwrap_or("?"),
                entry_date(st.class, st.effective_date).unwrap_or_else(|| "no date".to_owned()),
                // Only reversals are followed here. A hold may be resolved
                // and a period reopened without one.
                if st.live { "not reversed" } else { "reversed" },
            );
            for sup in &st.supersedes {
                line.push_str(&format!("  {:?} {:032x}", sup.kind, sup.target_vid.0));
                if let Some(reason) = reasons.get("supersession", sup.reason_code) {
                    line.push_str(&format!(" ({})", reason.name));
                }
            }
            line
        })
        .collect();
    let mut net_effect = Vec::with_capacity(report.net_positions.len());
    // A position is one account, unit and set of dimensions. The text names no
    // dimension, so it gives each account's sum, in the order of the codes.
    let mut net_by_account = std::collections::BTreeMap::new();
    for pos in &report.net_positions {
        let (acc_code, acc_name) = match accounts.get(&pos.account_ref) {
            Some(row) => (row.code.as_str(), row.name.as_str()),
            None => ("?", "?"),
        };
        let unit_code = registered_unit_code(pos.unit, units)?;
        let debits_str = render_amount(Amount::new(pos.unit, pos.debits), units)?;
        let credits_str = render_amount(Amount::new(pos.unit, pos.credits), units)?;
        let net_str = render_amount(Amount::new(pos.unit, pos.net_debit), units)?;
        let (_, net) = net_by_account
            .entry((acc_code, pos.unit))
            .or_insert((acc_name, 0_i128));
        *net = net.checked_add(pos.net_debit).ok_or_else(|| {
            Fail::Internal(format!("the net of account {acc_code} exceeds 128 bits"))
        })?;
        net_effect.push(obj(vec![
            ("account", s(acc_code)),
            ("account_vid", s(format!("{:032x}", pos.account_ref.0))),
            ("account_name", s(acc_name)),
            ("unit", s(unit_code)),
            ("debits", s(debits_str)),
            ("credits", s(credits_str)),
            ("net", s(net_str)),
        ]));
    }
    for ((code, unit), (name, net)) in net_by_account {
        let net = render_amount(Amount::new(unit, net), units)?;
        listed.push(format!("  net {code} {name}: {net}"));
    }
    let rendering = render_req
        .as_ref()
        .map(|request| {
            let mut nodes = Vec::with_capacity(report.entries.len());
            let mut edges = Vec::new();
            for st in &report.entries {
                let vid_hex = format!("{:032x}", st.vid.0);
                let (entry, _) = scope.read_entry(st.vid, Some(seq))??.ok_or_else(|| {
                    Fail::Internal(format!("missing lineage step E:{vid_hex} at {}", seq.0))
                })?;
                let amount_summary = entry
                    .proposal
                    .legs
                    .first()
                    .map(|leg| render_amount(leg.amount, units))
                    .transpose()?
                    .unwrap_or_else(|| "0".to_string());
                nodes.push(fa::LineageDiagramNode {
                    entry_vid_hex: vid_hex.clone(),
                    entry_class: st.class.name().unwrap_or("?").to_string(),
                    effective_date: entry_date(st.class, st.effective_date)
                        .unwrap_or_else(|| "no date".to_owned()),
                    recorded_at: st.recorded_at.0,
                    live: st.live,
                    amount_summary,
                });
                for sup in &st.supersedes {
                    edges.push(fa::LineageDiagramEdge {
                        from_entry_vid_hex: vid_hex.clone(),
                        to_entry_vid_hex: format!("{:032x}", sup.target_vid.0),
                        kind: fa::LineageEdgeKind::Supersedes,
                        detail: format!("{:?}", sup.kind),
                    });
                }
                if let Some(pending) = entry.proposal.pending.as_ref()
                    && let Some(resolved) = pending.resolution_of.as_ref()
                {
                    edges.push(fa::LineageDiagramEdge {
                        from_entry_vid_hex: vid_hex,
                        to_entry_vid_hex: format!("{:032x}", resolved.vid.0),
                        kind: fa::LineageEdgeKind::Resolves,
                        detail: "resolution".into(),
                    });
                }
            }
            let diagram: fa::LineageDiagramIr = fa::render_lineage_diagram(
                book.context().book_id,
                seq.0,
                &format!("{:032x}", report.root_vid.0),
                &nodes,
                &edges,
            )
            .map_err(|e| statement_render_fail("lineage diagram", e))?;
            let (bytes, tick) = match request.format {
                fa::StatementRenderFormat::Markdown => (diagram.markdown.as_bytes().to_vec(), None),
                fa::StatementRenderFormat::Svg => {
                    let tick = book.corroborated_tick_at(&read_cap, seq)??;
                    (diagram.svg.as_bytes().to_vec(), tick)
                }
                _ => unreachable!(),
            };
            let rendering = Rendering {
                bytes,
                tick,
                pdfa_valid: false,
                ir_digest: diagram.digest.0,
                markdown: diagram.markdown,
                already_written: false,
            };
            write_rendering(&ctx.files, request, &rendering)?;
            Ok::<_, Fail>(rendering)
        })
        .transpose()?;
    let human = format!(
        "lineage of entry {:032x} (root {:032x}) at {} · {} step(s) · fully_reversed={} · {} net cell(s)\n{}",
        vid.0,
        report.root_vid.0,
        seq.0,
        report.entries.len(),
        report.fully_reversed,
        net_effect.len(),
        listed.join("\n")
    );
    let mut actions = Vec::new();
    if !matches!(&book, BookRef::Replay { .. }) {
        if let Some(other) = report.entries.iter().rev().find(|step| step.vid != vid) {
            actions.push(entry_action(
                "entry",
                other.vid,
                seq,
                "Inspect the most recent other step, including its legs and evidence commitments.",
            ));
        }
        actions.push(entry_action(
            "entry",
            vid,
            seq,
            "Inspect the queried entry at this same prefix.",
        ));
    }
    out.event_with_actions(
        "lineage_explained",
        vec![
            ("query_entry", s(format!("{:032x}", report.queried_vid.0))),
            ("root_entry", s(format!("{:032x}", report.root_vid.0))),
            ("known_at", Json::Int(i128::from(seq.0))),
            ("fully_reversed", Json::Bool(report.fully_reversed)),
            (
                "replaced_by",
                report
                    .replaced_by
                    .map_or(Json::Null, |v| s(format!("{:032x}", v.0))),
            ),
            ("steps", Json::Arr(steps)),
            ("net_effect", Json::Arr(net_effect)),
        ],
        &human,
        &actions,
    );
    if let (Some(request), Some(rendering)) = (render_req.as_ref(), rendering) {
        emit_rendering(out, request, rendering);
    }
    Ok(())
}

pub(crate) fn untrusted_text_json(content: Option<String>, source: String) -> Json {
    match content.filter(|t| !t.is_empty()) {
        Some(text) => obj(vec![("untrusted_content", s(text)), ("source", s(source))]),
        None => Json::Null,
    }
}

/// The `extraction_info` shape: how a derived text document was extracted
/// (fa-646), without its text (`fa document read` shows that).
fn extraction_info_json(info: Option<&fa_journal::evidence::DerivedExtractionInfo>) -> Json {
    info.map_or(Json::Null, |x| {
        obj(vec![
            ("method", s(&x.method)),
            ("tool_name", s(&x.tool_name)),
            ("tool_version", s(&x.tool_version)),
            ("replayable", Json::Bool(x.replayable)),
            ("text_bytes", Json::Int(i128::from(x.extracted_text_bytes))),
        ])
    })
}

/// The `connector_attestation` shape: who vouched for a connector document,
/// for what, and what that does and does not prove (fa-r8zg.25).
fn connector_attestation_json(
    attestation: Option<&fa_journal::evidence::SignedConnectorAttestation>,
) -> Json {
    attestation.map_or(Json::Null, |a| {
        obj(vec![
            ("connector", s(&a.connector_name)),
            ("version", s(&a.connector_version)),
            ("key_id", s(hex(&a.key_id()))),
            ("party", s(&a.party)),
            ("account", s(&a.account_code)),
            ("sequence", Json::Int(i128::from(a.connector_sequence))),
            (
                "retrieved_at_unix_secs",
                Json::Int(i128::from(a.retrieval_time_unix_secs)),
            ),
            ("transcript_digest", s(hex(&a.transcript_digest))),
            ("statement", s(a.explanation())),
        ])
    })
}

fn explain_evidence_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    let example = "fa explain evidence <entry-vid> --book <dir>";
    let raw = args
        .positional
        .get(2)
        .ok_or_else(|| usage("explain evidence needs an entry vid (32 hex)", example))?;
    if let Some(extra) = args.positional.get(3) {
        return Err(usage(format!("unexpected argument `{extra}`"), example));
    }
    let vid = parse_entry_target(raw, example)?;
    let who = ctx.principal(args);
    let read_cap = ctx.capability(args, &["read"])?;
    // An entry's evidence: its period is known only once it is read
    // (doctrine 8, fa-0x0).
    let book = ctx.books.open_admitted(args, |book| {
        book.read_scope(who, &read_cap)??.admit_whole_book(None)??;
        Ok(())
    })?;
    let ex = book
        .explain_entry_evidence(&read_cap, vid)??
        .ok_or_else(|| {
            usage(
                format!("no entry {:032x} in this book", vid.0),
                "pass a committed entry vid from `fa post` or `fa explain balance`",
            )
        })?;
    // The closure includes reviews and supplements at HEAD. The posting
    // sequence belongs in data.recorded_at, not the observation coordinate.
    let policy = fa_registry::evidence_policy::EvidencePolicy::embedded()
        .map_err(|e| Fail::Internal(format!("evidence_policy.toml: {e}")))?;
    let reasons =
        ReasonCodes::embedded().map_err(|e| Fail::Internal(format!("reason_codes.toml: {e}")))?;
    let min_row = policy.minimum(&ex.class);
    let accepted_kinds: Vec<Json> = policy
        .kinds
        .iter()
        .filter(|kind| min_row.is_some_and(|m| m.kinds.admits(kind.tag)))
        .map(|kind| s(&kind.name))
        .collect();
    let mut docs_json = Vec::with_capacity(ex.documents.len());
    let mut legacy_connector_count = 0usize;
    let mut connector_note = String::new();
    for doc in &ex.documents {
        let role_name = policy
            .roles
            .iter()
            .find(|r| r.tag == doc.role)
            .map(|r| r.name.as_str());
        let kind_name = policy
            .kinds
            .iter()
            .find(|k| k.tag == doc.kind)
            .map_or("?", |k| k.name.as_str());
        let grade_row = policy.grades.iter().find(|g| g.tag == doc.grade);
        let grade_name = grade_row.map_or("?", |g| g.name.as_str());
        let is_self_sourced = grade_row.is_some_and(|g| g.self_sourced);
        if let Some(attestation) = &doc.connector_attestation {
            connector_note.push_str(&format!(
                "\n  D:{}: {}",
                hex(&doc.document_oid.0),
                attestation.explanation()
            ));
        }
        if fa_journal::evidence::legacy_self_asserted_connector(
            &policy,
            doc.grade,
            doc.connector_attestation.is_some(),
        ) {
            legacy_connector_count += 1;
            out.warn(format!(
                "document D:{} carries legacy Connector grade whose transcript was self-asserted without an authenticated external connector signature (fa-r8zg.16 / fa-r8zg.25)",
                hex(&doc.document_oid.0)
            ));
        }
        let counts = min_row.is_some_and(|m| m.kinds.admits(doc.kind))
            && (!is_self_sourced
                || doc
                    .review
                    .as_ref()
                    .is_some_and(|r| r.reviewer != doc.retrieved_by));
        let reviews: Vec<Json> = doc
            .review
            .iter()
            .map(|r| {
                obj(vec![
                    (
                        "attestation_vid",
                        s(format!("{:032x}", r.attestation_vid.0)),
                    ),
                    ("reviewer", s(format!("{:032x}", r.reviewer.0))),
                    (
                        "against",
                        Json::Arr(r.against.iter().map(|o| s(hex(&o.0))).collect()),
                    ),
                    ("recorded_at", Json::Int(i128::from(r.recorded_at.0))),
                ])
            })
            .collect();
        let mut supplements = Vec::new();
        for sup in &ex.supplements {
            for sref in &sup.documents {
                if sref.document_oid == doc.document_oid {
                    let srole = policy
                        .roles
                        .iter()
                        .find(|r| r.tag == sref.role)
                        .map(|r| r.name.as_str());
                    supplements.push(obj(vec![
                        ("supplement_vid", s(format!("{:032x}", sup.vid.0))),
                        ("document_oid", s(hex(&sref.document_oid.0))),
                        ("role", Json::Int(i128::from(sref.role))),
                        ("role_name", srole.map_or(Json::Null, s)),
                        ("recorded_at", Json::Int(i128::from(sup.recorded_at.0))),
                    ]));
                }
            }
        }
        // fa-646: a derived text document names how it was extracted and
        // the documents it derives from, ancestors included.
        let lineage: Vec<Json> = doc
            .derived_from
            .iter()
            .map(|src| {
                let kind = policy
                    .kinds
                    .iter()
                    .find(|k| k.tag == src.kind)
                    .map_or("?", |k| k.name.as_str());
                let grade = policy
                    .grades
                    .iter()
                    .find(|g| g.tag == src.grade)
                    .map_or("?", |g| g.name.as_str());
                obj(vec![
                    ("document_oid", s(hex(&src.document_oid.0))),
                    ("doc_commit", s(hex(&src.doc_commit))),
                    ("kind", s(kind)),
                    ("mime", s(&src.mime)),
                    ("grade", s(grade)),
                    ("size", Json::Int(i128::from(src.size))),
                    ("recorded_at", Json::Int(i128::from(src.recorded_at.0))),
                    ("extraction", extraction_info_json(src.extraction.as_ref())),
                    (
                        "derived_from",
                        Json::Arr(src.derived_from.iter().map(|o| s(hex(&o.0))).collect()),
                    ),
                ])
            })
            .collect();
        docs_json.push(obj(vec![
            ("document_oid", s(hex(&doc.document_oid.0))),
            ("doc_commit", s(hex(&doc.doc_commit))),
            ("role", Json::Int(i128::from(doc.role))),
            ("role_name", role_name.map_or(Json::Null, s)),
            ("kind", s(kind_name)),
            ("grade", s(grade_name)),
            ("self_sourced", Json::Bool(is_self_sourced)),
            ("size", Json::Int(i128::from(doc.size))),
            ("recorded_at", Json::Int(i128::from(doc.recorded_at.0))),
            ("reviews", Json::Arr(reviews)),
            ("supplements", Json::Arr(supplements)),
            ("extraction", extraction_info_json(doc.extraction.as_ref())),
            ("derived_from", Json::Arr(lineage)),
            (
                "connector_attestation",
                connector_attestation_json(doc.connector_attestation.as_ref()),
            ),
            ("counts_toward_minimum", Json::Bool(counts)),
        ]));
    }
    let manual_assertions: Vec<Json> = ex
        .manual_assertion
        .iter()
        .map(|ma| {
            let reason_name = reasons
                .get("manual_assertion", ma.reason_code)
                .map(|r| r.name.as_str());
            obj(vec![
                (
                    "attestation_vid",
                    s(format!("{:032x}", ma.attestation_vid.0)),
                ),
                ("asserter", s(format!("{:032x}", ma.principal.0))),
                ("reason_code", Json::Int(i128::from(ma.reason_code))),
                ("reason", reason_name.map_or(Json::Null, s)),
                ("recorded_at", Json::Int(i128::from(ma.recorded_at.0))),
            ])
        })
        .collect();
    // Every supplement with all its documents: an attachment usually
    // cites a document the entry itself does not (plan §9.2).
    let supplements: Vec<Json> = ex
        .supplements
        .iter()
        .map(|sup| {
            let documents = sup
                .documents
                .iter()
                .map(|d| {
                    obj(vec![
                        ("document_oid", s(hex(&d.document_oid.0))),
                        ("doc_commit", s(hex(&d.doc_commit))),
                        (
                            "role",
                            s(policy
                                .roles
                                .iter()
                                .find(|r| r.tag == d.role)
                                .map_or_else(|| d.role.to_string(), |r| r.name.clone())),
                        ),
                    ])
                })
                .collect();
            obj(vec![
                ("supplement_vid", s(format!("{:032x}", sup.vid.0))),
                ("attached_by", s(format!("{:032x}", sup.attached_by.0))),
                ("body_digest", s(hex(&sup.body_digest))),
                ("recorded_at", Json::Int(i128::from(sup.recorded_at.0))),
                ("documents", Json::Arr(documents)),
            ])
        })
        .collect();
    // Plan §9.2 (fa-ge0y): every member of the provenance closure, in
    // canonical order, with the original and current closure digests.
    let closure_members: Vec<Json> = ex
        .closure
        .members
        .iter()
        .map(|m| {
            obj(vec![
                ("kind", s(m.kind.name())),
                (
                    "vid",
                    m.vid.map_or(Json::Null, |vid| s(format!("{:032x}", vid.0))),
                ),
                (
                    "digest",
                    m.digest.as_ref().map_or(Json::Null, |d| s(hex(d))),
                ),
                (
                    "role",
                    m.role.map_or(Json::Null, |tag| {
                        s(policy
                            .roles
                            .iter()
                            .find(|r| r.tag == tag)
                            .map_or_else(|| tag.to_string(), |r| r.name.clone()))
                    }),
                ),
                (
                    "recorded_at",
                    m.recorded_at
                        .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
                ),
            ])
        })
        .collect();
    let legacy_note = if legacy_connector_count > 0 {
        format!(
            " · warning: {legacy_connector_count} document(s) carry legacy Connector grade whose transcript was self-asserted without an authenticated external connector signature (fa-r8zg.16)"
        )
    } else {
        String::new()
    };
    let human = format!(
        "evidence of entry {:032x} ({}) · minimum {} document(s) · satisfied={} · {} cited document(s) · {} supplement(s) · closure of {} member(s) {}{}{connector_note}",
        ex.entry_vid.0,
        ex.class,
        ex.min_documents,
        ex.minimum_satisfied,
        ex.documents.len(),
        ex.supplements.len(),
        ex.closure.members.len(),
        hex(&ex.closure.digest),
        legacy_note
    );
    let mut actions = Vec::new();
    if !matches!(&book, BookRef::Replay { .. }) {
        if let Some(doc) = ex.documents.first() {
            actions.push((
                format!("fa document show D:{} --json", hex(&doc.document_oid.0)),
                "Inspect current custody of the first citation. For others use documents[].document_oid.".into(),
            ));
        }
        actions.push(entry_action(
            "entry",
            vid,
            book.head(&read_cap)??,
            "Compare the closure with the entry and its original citations at this sequence.",
        ));
    }
    out.event_with_actions(
        "evidence_explained",
        vec![
            ("entry", s(format!("{:032x}", ex.entry_vid.0))),
            ("entry_digest", s(hex(&ex.entry_digest))),
            ("proposal_digest", s(hex(&ex.proposal_digest))),
            ("class", s(&ex.class)),
            ("recorded_at", Json::Int(i128::from(ex.recorded_at.0))),
            ("min_documents", Json::Int(i128::from(ex.min_documents))),
            ("accepted_kinds", Json::Arr(accepted_kinds)),
            ("accepts_self_sourced", Json::Bool(true)),
            (
                "accepts_manual_assertion",
                Json::Bool(ex.manual_assertion_allowed),
            ),
            ("satisfied", Json::Bool(ex.minimum_satisfied)),
            ("documents", Json::Arr(docs_json)),
            ("supplements", Json::Arr(supplements)),
            ("manual_assertions", Json::Arr(manual_assertions)),
            (
                "closure",
                obj(vec![
                    ("digest", s(hex(&ex.closure.digest))),
                    ("original_digest", s(hex(&ex.closure.original_digest))),
                    ("members", Json::Arr(closure_members)),
                ]),
            ),
        ],
        &human,
        &actions,
    );
    Ok(())
}

fn explain_refusal_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    let example = "fa explain refusal FA-REF-001 [--json]";
    let given = args
        .positional
        .get(2)
        .ok_or_else(|| usage("explain refusal needs a refusal code (FA-REF-nnn)", example))?;
    if let Some(extra) = args.positional.get(3) {
        return Err(usage(format!("unexpected argument `{extra}`"), example));
    }
    // An error's instance id (`FA-REF-nnn:<16 hex>`) expands its code.
    let target = crate::refusal_object::code_of(given);
    let instance = (target != given.as_str()).then(|| given.clone());
    if let Some(id) = &instance
        && !crate::refusal_object::is_instance_id(id)
    {
        return Err(usage(
            format!("`{id}` is neither a refusal code nor a refusal instance id"),
            "pass FA-REF-nnn, or an error's refusal.id (FA-REF-nnn:<16 hex digits>)",
        ));
    }
    let catalog = fa_registry::refusal_catalog::RefusalCatalog::embedded()
        .map_err(|e| Fail::Internal(format!("refusal_catalog.toml: {e}")))?;
    let row = catalog
        .by_code(target)
        .or_else(|| catalog.by_name(target))
        .ok_or_else(|| {
            usage(
                format!("unknown refusal code `{target}`"),
                "pass a registered FA-REF-nnn code from registries/refusal_catalog.toml",
            )
        })?;
    let classes = fa_registry::EntryClasses::embedded()
        .map_err(|e| Fail::Internal(format!("entry_classes.toml: {e}")))?;
    let matrix = fa_registry::Admissibility::embedded(&classes)
        .map_err(|e| Fail::Internal(format!("admissibility.toml: {e}")))?;
    let sod = fa_registry::sod_policy::SodPolicy::embedded(&classes, &matrix)
        .map_err(|e| Fail::Internal(format!("sod_policy.toml: {e}")))?;

    let mut admissibility_cells = Vec::new();
    if row.code == "FA-REF-003"
        || row.code == "FA-REF-013"
        || row.code == "FA-REF-051"
        || row.code == "FA-REF-062"
        || row.code == "FA-REF-070"
        || row.cite.contains("Appendix C")
        || row.cite.contains("admissibility.toml")
    {
        for c in classes.posting() {
            for state in fa_registry::ALL_STATES {
                if let Some(decision) = matrix.decide(&c.name, state) {
                    let include = match row.code.as_str() {
                        "FA-REF-003" => matches!(decision, fa_registry::Decision::Refuse),
                        "FA-REF-013" | "FA-REF-016" => {
                            matches!(decision, fa_registry::Decision::With { .. })
                        }
                        _ => true,
                    };
                    if include {
                        admissibility_cells
                            .push(explain_admissibility_cell_json(&c.name, state, decision));
                    }
                }
            }
        }
    }

    let mut sod_rules = Vec::new();
    if matches!(
        row.code.as_str(),
        "FA-REF-016" | "FA-REF-017" | "FA-REF-018" | "FA-REF-019" | "FA-REF-020"
    ) || row.cite.contains("sod_policy.toml")
        || row.cite.contains("§14.3")
    {
        for rule in &sod.rules {
            sod_rules.push(obj(vec![
                ("action", s(&rule.name)),
                ("conflict_with", s(rule.requirement.exclusions.join(","))),
                (
                    "min_distinct_principals",
                    Json::Int(i128::from(rule.requirement.approvers.saturating_add(1))),
                ),
                (
                    "agent_eligible",
                    Json::Bool(
                        rule.requirement
                            .approver_profiles
                            .iter()
                            .any(|p| p == "Agent"),
                    ),
                ),
                ("refusal_code", s(&row.code)),
            ]));
        }
    }

    let message = format!(
        "{} ({}): {} [owners: {}]",
        row.code,
        row.name,
        row.cite,
        row.owners.join(", ")
    );
    let outcome_class = if catalog.is_durable_outcome(&row.code) {
        "durable-outcome"
    } else {
        "ephemeral"
    };
    let human = format!(
        "{} ({}) · exit {} ({}, {outcome_class})\ncite: {}\nfix:  {}",
        row.code, row.name, row.exit, row.exit_name, row.cite, row.fix
    );
    out.event(
        "refusal_explained",
        vec![
            ("id", s(&row.code)),
            ("instance", instance.map_or(Json::Null, s)),
            ("exit", Json::Int(i128::from(row.exit))),
            ("class", s(&row.exit_name)),
            ("cite", s(&row.cite)),
            ("message", s(&message)),
            ("fix", s(&row.fix)),
            ("admissibility_cells", Json::Arr(admissibility_cells)),
            ("sod_rules", Json::Arr(sod_rules)),
        ],
        &human,
    );
    Ok(())
}

/// The latest corroborated TimeEvidence tick committed before `recorded_at`
/// (plan §7.1a): the entry recorded at that sequence was recorded after the
/// tick's observed UTC instant. fad journals one immediately before every
/// close it performs; a prefix with no corroborated tick yields null, never
/// a clock reading taken now.
fn recorded_after_tick(
    book: &impl super::ReadSource,
    capability: &Capability,
    recorded_at: CommitSeq,
) -> Result<Json, Fail> {
    let Some(before) = recorded_at.0.checked_sub(1) else {
        return Ok(Json::Null);
    };
    let Some(tick) = book.corroborated_tick_at(capability, CommitSeq(before))?? else {
        return Ok(Json::Null);
    };
    let Some((entry, tick_seq)) = book
        .read_scope(capability.holder(), capability)??
        .read_entry(tick.entry, Some(CommitSeq(before)))??
    else {
        return Err(Fail::Internal(format!(
            "the corroborated tick {:032x} has no entry",
            tick.entry.0
        )));
    };
    let Some(fa_model::ControlPayload::TimeTick {
        observed_utc_ns,
        source,
        monotonic_ok,
    }) = entry.proposal.control
    else {
        return Err(Fail::Internal(format!(
            "the corroborated tick {:032x} is not a TimeEvidence entry",
            tick.entry.0
        )));
    };
    Ok(obj(vec![
        ("entry", s(format!("{:032x}", tick.entry.0))),
        ("recorded_at", Json::Int(i128::from(tick_seq.0))),
        ("observed_utc_ns", Json::Int(i128::from(observed_utc_ns))),
        ("source", Json::Int(i128::from(source))),
        ("monotonic_ok", Json::Bool(monotonic_ok)),
    ]))
}

fn explain_period_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    let example = "fa explain period FY2026-P01 --book <dir>";
    let code = args
        .positional
        .get(2)
        .ok_or_else(|| usage("explain period needs a period code", example))?;
    if let Some(extra) = args.positional.get(3) {
        return Err(usage(format!("unexpected argument `{extra}`"), example));
    }
    let who = ctx.principal(args);
    let read_cap = ctx.capability(args, &["read"])?;
    // It reaches its one period, judged before the calendar, head coordinate,
    // or access receipt is touched (doctrine 8, fa-0x0).
    let book = ctx.books.open_admitted(args, |book| {
        book.read_scope(who, &read_cap)??
            .admit_periods(&[code.as_str()], None)??;
        Ok(())
    })?;
    let period = match book.read_scope(who, &read_cap)??.period_at(code, None)?? {
        Some(period) => period,
        None => {
            let head = book.head(&read_cap)??;
            return Err(fa_journal::Refusal::unknown_period(code, head).into());
        }
    };
    out.effective(format!("period:{code}"));
    let reasons =
        ReasonCodes::embedded().map_err(|e| Fail::Internal(format!("reason_codes.toml: {e}")))?;
    let transitions_raw = book.period_transitions(&read_cap, code)??;
    // A case is a whole-book record: only a reader who may list the book's
    // cases sees its number. Every reader sees the reference the period's own
    // control entry records.
    let cases = if transitions_raw.iter().any(|t| t.case_ref.is_some()) {
        book.cases(&read_cap)?.unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut transitions = Vec::with_capacity(transitions_raw.len());
    for t in &transitions_raw {
        let reason_name = reasons
            .get(
                fa_journal::period::reason_scope_of(t.from, t.to),
                t.reason_code,
            )
            .map(|r| r.name.as_str());
        transitions.push(obj(vec![
            ("control_entry", s(format!("{:032x}", t.entry_vid.0))),
            ("from", s(t.from.name())),
            ("to", s(t.to.name())),
            ("reason_code", Json::Int(i128::from(t.reason_code))),
            ("reason", reason_name.map_or(Json::Null, s)),
            (
                "case",
                t.case_ref
                    .and_then(|case| cases.iter().find(|view| view.vid == case))
                    .map_or(Json::Null, |view| Json::Int(i128::from(view.body.ordinal))),
            ),
            (
                "case_ref",
                t.case_ref
                    .map_or(Json::Null, |case| s(format!("{:032x}", case.0))),
            ),
            ("principal", s(format!("{:032x}", t.principal_ref.0))),
            ("approvals", Json::Int(t.approvals.len() as i128)),
            ("effective_date", s(t.effective_date.render())),
            ("recorded_at", Json::Int(i128::from(t.recorded_at.0))),
            (
                "recorded_after",
                recorded_after_tick(&book, &read_cap, t.recorded_at)?,
            ),
        ]));
    }

    let classes = fa_registry::EntryClasses::embedded()
        .map_err(|e| Fail::Internal(format!("entry_classes.toml: {e}")))?;
    let matrix = fa_registry::Admissibility::embedded(&classes)
        .map_err(|e| Fail::Internal(format!("admissibility.toml: {e}")))?;
    let opening_date = book.spec(&read_cap)??.opening_date;
    let pre_opening = matrix
        .pre_opening()
        .is_some_and(|r| r.governs(period.kind, period.end, opening_date));
    let mut admissible_classes = Vec::new();
    for c in classes.posting() {
        let decision = fa_journal::decide_admissibility_cell(
            &matrix,
            &c.name,
            period.state,
            fa_registry::DispositionFamily::Standard,
            period.kind,
            pre_opening,
        )
        .unwrap_or(fa_registry::Decision::Refuse);
        admissible_classes.push(explain_admissibility_cell_json(
            &c.name,
            period.state,
            &decision,
        ));
    }

    let human = format!(
        "period {} ({}, {}) · {}..={} · FY{} · {} transition(s)",
        period.code,
        kind_name(period.kind),
        period.state.name(),
        period.start.render(),
        period.end.render(),
        period.fiscal_year,
        transitions_raw.len()
    );
    out.event(
        "period_explained",
        vec![
            ("code", s(&period.code)),
            ("kind", s(kind_name(period.kind))),
            ("state", s(period.state.name())),
            ("start", s(period.start.render())),
            ("end", s(period.end.render())),
            ("fiscal_year", Json::Int(i128::from(period.fiscal_year))),
            ("transitions", Json::Arr(transitions)),
            ("admissible_classes", Json::Arr(admissible_classes)),
        ],
        &human,
    );
    Ok(())
}

fn explain_register_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    let example = "fa explain register 1000 --period FY2026-P01 [--unit USD] [--as-known-at HEAD|<seq>] [--render md | --render pdfa --out register.pdf] --book <dir>";
    let render_req = render_request(args, example)?;
    let code = args
        .positional
        .get(2)
        .ok_or_else(|| usage("explain register needs an account code", example))?;
    if let Some(extra) = args.positional.get(3) {
        return Err(usage(format!("unexpected argument `{extra}`"), example));
    }
    if args.flag_all("--period").len() > 1 {
        return Err(usage(
            "explain register explains one period at a time",
            example,
        ));
    }
    let period = args.require("--period", "FY2026-P01")?;
    let who = ctx.principal(args);
    let read_cap = ctx.capability(args, &["read"])?;
    let mut resolved_known_at = None;
    let book = ctx.books.open_admitted_unstamped(args, |book| {
        // It reaches its one period at its frontier, and verifies the stored
        // cells as they are at the head, so a known-at pin refuses it
        // (doctrine 8, fa-0x0).
        let scope = book.read_scope(who, &read_cap)??;
        let (known_at, _) = known_at_read_flag(args, book, out, &read_cap)?;
        scope.admit_periods(&[period], known_at)??;
        scope.admit_periods(&[period], None)??;
        if let Some(seq) = known_at {
            match check_recorded_seq_not_future(book, &read_cap, seq)? {
                RecordedSeqCheck::Existing => {}
                RecordedSeqCheck::BeyondHead(head) => {
                    let msg = match head {
                        Some(head) => {
                            format!("known-at sequence {} is beyond book head {}", seq.0, head.0)
                        }
                        None => format!("known-at sequence {} is beyond book head", seq.0),
                    };
                    return Err(Fail::Book(BookError::Registers(
                        fa_registers::RegisterError::InvalidSelection(msg),
                    )));
                }
            }
        }
        resolved_known_at = Some(known_at);
        Ok(())
    })?;
    let known_at = resolved_known_at.flatten();
    if let Some(seq) = known_at {
        out.at_prefix(&book, seq);
    } else {
        out.at_book(&book)?;
    }
    let filter_units = match known_at {
        Some(seq) => super::units_at_known_at(&book, seq),
        None => std::borrow::Cow::Borrowed(&book.context().units),
    };
    // A code written alone covers each precision version posted in the
    // period; `EUR@v0` covers that one.
    let unit_filter: Option<(fa_money::UnitId, String)> = match args.flag("--unit") {
        None => None,
        Some(ucode) => {
            let uid = filter_units.lookup(ucode).ok_or_else(|| {
                usage(
                    format!("unknown unit `{ucode}`"),
                    "pass a registered unit code such as USD",
                )
            })?;
            Some((uid, ucode.to_string()))
        }
    };
    let selected = |unit: u32| {
        unit_filter.as_ref().is_none_or(|(uid, code)| {
            unit == uid.0
                || (!code.contains("@v") && filter_units.same_family(fa_money::UnitId(unit), *uid))
        })
    };
    let account = account_vid(book.context().book_id, code);
    let explain_error = |error| explanation_selection_error(&book, &read_cap, code, period, error);
    let ex = book
        .explain_balance(&read_cap, account, period, known_at)
        .map_err(explain_error)??;
    let render_units = super::units_at_known_at(&book, ex.known_at);
    validate_balance_explanation_units(&ex, &render_units)?;
    let v = book.verify_registers(&read_cap, period)??;
    out.known_at(ex.known_at);
    out.effective(format!("period:{}", ex.period));

    let units = render_units.as_ref();
    let render = |unit: u32, m: i128| render_amount(Amount::new(fa_money::UnitId(unit), m), units);
    let unit_name = |unit: u32| registered_unit_spelling(fa_money::UnitId(unit), units);
    let account_row = &ex.account_row;
    let type_name = AccountType(account_row.account_type).name().unwrap_or("?");
    let reasons =
        ReasonCodes::embedded().map_err(|e| Fail::Internal(format!("reason_codes.toml: {e}")))?;

    let mut by_unit: std::collections::BTreeMap<u32, [i128; 6]> = std::collections::BTreeMap::new();
    for c in &ex.cells {
        if selected(c.key.unit_id) {
            let row = by_unit.entry(c.key.unit_id).or_insert([0; 6]);
            row[0] = c.debits;
            row[1] = c.credits;
            row[2] = i128::from(c.entry_count);
        }
    }
    for c in &ex.pending {
        if selected(c.key.unit_id) {
            let row = by_unit.entry(c.key.unit_id).or_insert([0; 6]);
            row[3] = c.debits;
            row[4] = c.credits;
            row[5] = i128::from(c.entry_count);
        }
    }
    let cells: Vec<Json> = by_unit
        .iter()
        .map(|(u, [d, c, n, pd, pc, pn])| {
            Ok(obj(vec![
                ("unit", s(unit_name(*u)?)),
                ("debits", s(render(*u, *d)?)),
                ("credits", s(render(*u, *c)?)),
                ("net", s(render(*u, d - c)?)),
                ("entry_count", Json::Int(*n)),
                ("debits_pending", s(render(*u, *pd)?)),
                ("credits_pending", s(render(*u, *pc)?)),
                ("pending_count", Json::Int(*pn)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    let contributions: Vec<Json> = ex
        .contributions
        .iter()
        .filter(|c| selected(c.unit_id))
        .map(|c| {
            Ok(obj(vec![
                ("entry", s(format!("{:032x}", c.entry.0))),
                ("entry_digest", s(hex(&c.entry_digest))),
                ("class", s(c.class.name().unwrap_or("?"))),
                ("effective_date", s(c.effective_date.render())),
                ("recorded_at", Json::Int(i128::from(c.recorded_at.0))),
                ("ordinal", Json::Int(i128::from(c.ordinal))),
                ("side", s(side_name(c.side))),
                ("amount", s(render(c.unit_id, c.mantissa)?)),
                ("column", s(c.column.name())),
                (
                    "released_at",
                    c.released_at
                        .map_or(Json::Null, |r| Json::Int(i128::from(r.0))),
                ),
                (
                    "resolves",
                    c.resolves
                        .map_or(Json::Null, |v| s(format!("{:032x}", v.0))),
                ),
                (
                    "supersedes",
                    Json::Arr(
                        c.supersedes
                            .iter()
                            .map(|l| lineage_json(l, &reasons))
                            .collect(),
                    ),
                ),
                (
                    "evidence",
                    Json::Arr(
                        c.evidence
                            .iter()
                            .map(|e| {
                                obj(vec![
                                    ("document_oid", s(hex(&e.document_oid.0))),
                                    ("doc_commit", s(hex(&e.doc_commit))),
                                    ("role", Json::Int(i128::from(e.role))),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]))
        })
        .collect::<Result<_, Fail>>()?;

    let cache_status = match v.cache_status {
        fa_registers::CacheStatus::Uninitialized => "uninitialized",
        fa_registers::CacheStatus::Verified => "verified",
        fa_registers::CacheStatus::Corrupt => "corrupt",
    };
    let steward = fa_policy::Steward::embedded().map_err(|e| Fail::Internal(e.to_string()))?;
    let decision_card = fa_policy::decide_register_checkpoint_cadence(
        Some(steward.policy_oid),
        steward.policy_oid,
        &ex.period,
        v.verified_through.map_or(0, |s| s.0),
        ex.known_at.0,
        v.lag_entries as u64,
        ex.contributions.len() as u64,
    );
    let decision_card_bytes = decision_card
        .canonical_bytes()
        .map_err(|e| Fail::Internal(e.to_string()))?;
    let decision_card_digest = decision_card
        .digest()
        .map_err(|e| Fail::Internal(e.to_string()))?;
    let rendering = render_req
        .as_ref()
        .map(|request| {
            let held: Vec<u32> = by_unit.keys().copied().collect();
            let unit_id = match held.as_slice() {
                [] => unit_filter
                    .as_ref()
                    .map_or_else(|| book.base_unit().0, |(uid, _)| uid.0),
                [unit] => *unit,
                [first, ..] => {
                    let names = held
                        .iter()
                        .map(|unit| unit_name(*unit))
                        .collect::<Result<Vec<_>, Fail>>()?;
                    return Err(usage(
                        format!(
                            "a rendered register shows one unit, and this account has postings in {} in {}",
                            names.join(" and "),
                            ex.period
                        ),
                        format!("add --unit {}", unit_name(*first)?),
                    ));
                }
            };
            let specs = unit_format_specs(units, [unit_id])?;
            let rows: Vec<fa::RegisterIrRow> = ex
                .contributions
                .iter()
                .filter(|c| c.unit_id == unit_id && c.column.name() == "posted")
                .map(|c| {
                    let (debit, credit) = match c.side {
                        Side::Debit => (c.mantissa, 0),
                        Side::Credit => (0, c.mantissa),
                    };
                    fa::RegisterIrRow {
                        recorded_at: c.recorded_at.0,
                        effective_date: c.effective_date.render(),
                        entry_vid_hex: format!("{:032x}", c.entry.0),
                        description: format!(
                            "{} leg {}",
                            c.class.name().unwrap_or("posting"),
                            c.ordinal
                        ),
                        debit,
                        credit,
                    }
                })
                .collect();
            let input = fa::RegisterIrInput {
                book_id: book.context().book_id,
                branch_id: Id128::TRUNK,
                known_at: ex.known_at.0,
                account_code: account_row.code.clone(),
                account_name: account_row.name.clone(),
                unit_id,
                opening_balance: 0,
                rows,
            };
            let ir = fa::render_register_ir(&input, &specs)
                .map_err(|e| statement_render_fail("register IR", e))?;
            let rendering = render_ir(&book, &ctx.files, &read_cap, request, &ir)?;
            write_rendering(&ctx.files, request, &rendering)?;
            Ok::<_, Fail>(rendering)
        })
        .transpose()?;
    let human = format!(
        "register {} {} ({type_name}) in {} · cache_status={cache_status} · green={} · stale={} · lag={} · decision_card={}",
        account_row.code,
        account_row.name,
        ex.period,
        v.is_green(),
        v.stale,
        v.lag_entries,
        hex(&decision_card_digest)
    );
    out.event(
        "register_explained",
        vec![
            ("account", s(&account_row.code)),
            ("account_vid", s(format!("{:032x}", account_row.vid.0))),
            ("name", s(&account_row.name)),
            ("type", s(type_name)),
            ("period", s(&ex.period)),
            (
                "unit",
                unit_filter.as_ref().map_or(Json::Null, |(_, code)| s(code)),
            ),
            ("known_at", Json::Int(i128::from(ex.known_at.0))),
            (
                "watermark",
                ex.watermark
                    .map_or(Json::Null, |w| Json::Int(i128::from(w.0))),
            ),
            ("fold_digest", s(hex(&ex.fold_digest))),
            ("green", Json::Bool(v.is_green())),
            ("cache_status", s(cache_status)),
            (
                "verified_through",
                v.verified_through
                    .map_or(Json::Null, |s| Json::Int(i128::from(s.0))),
            ),
            ("stale", Json::Bool(v.stale)),
            ("lag_entries", Json::Int(v.lag_entries as i128)),
            ("decision_card_digest", s(hex(&decision_card_digest))),
            ("decision_card_bytes", s(hex(&decision_card_bytes))),
            ("cells", Json::Arr(cells)),
            ("contributions", Json::Arr(contributions)),
        ],
        &human,
    );
    if let (Some(request), Some(rendering)) = (render_req.as_ref(), rendering) {
        emit_rendering(out, request, rendering);
    }
    Ok(())
}

/// `fa explain balance <account> --period <code> [--as-known-at HEAD|<seq>]`.
fn explain_balance_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    let page = args
        .switch("--summary")
        .then(|| {
            args.flag("--offset")
                .unwrap_or("0")
                .parse::<usize>()
                .map_err(|_| {
                    usage(
                        "invalid contribution offset",
                        "use the previous page's next_offset and known_at",
                    )
                })
        })
        .transpose()?;
    let example = "fa explain balance 1000 --period FY2026-P03 --book <dir>";
    let code = args
        .positional
        .get(2)
        .ok_or_else(|| usage("explain balance needs an account code", example))?;
    if let Some(extra) = args.positional.get(3) {
        return Err(usage(format!("unexpected argument `{extra}`"), example));
    }
    if args.flag_all("--period").len() > 1 {
        return Err(usage(
            "explain balance explains one period at a time",
            "fa explain balance <account> --period <code>; fa tb for several periods",
        ));
    }
    if args.flag_all("--certificate-out").len() > 1 {
        return Err(usage(
            "--certificate-out may be supplied only once",
            "fa explain balance --help",
        ));
    }
    let period = args.require("--period", "FY2026-P03")?;
    let view = crate::issuance::reported_view(
        args,
        "fa explain balance 1000 --period FY2026-P03 --as-originally-reported | --as-issued-to <audience> | --as-reported-in C:<oid>",
    )?;
    let who = ctx.principal(args);
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let read_cap = ctx.capability(
        args,
        if certify {
            &["read", "produce"]
        } else {
            &["read"]
        },
    )?;
    let certify_cap = if certify {
        Some(read_cap.clone())
    } else {
        None
    };
    let is_scenario_branch = args
        .flag("--branch")
        .is_some_and(|branch| branch != "trunk");
    let mut resolved_coordinate = None;
    let mut admitted_seq = None;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        if let Some(capability) = certify_cap.as_ref() {
            admit_direct_certification(
                book,
                capability,
                "certifying and retaining a balance explanation",
            )?;
            if !is_scenario_branch {
                resolved_coordinate = Some(known_at_read_flag(args, book, out, capability)?);
            }
            prepare_native_certificate_history(book, capability, None)?;
        } else {
            let scope = book.read_scope(who, &read_cap)??;
            if !is_scenario_branch {
                let coordinate = known_at_read_flag(args, book, out, &read_cap)?;
                let account = account_vid(book.context().book_id, code);
                let seq = scope.admit_report(
                    &ReportSelection::ExplainBalance {
                        account,
                        period: period.to_string(),
                    },
                    coordinate.0,
                )??;
                resolved_coordinate = Some(coordinate);
                admitted_seq = Some(seq);
            }
        }
        Ok(())
    })?;
    let (mut known_at, requested_utc_ns) = match resolved_coordinate {
        Some(coordinate) => coordinate,
        None => known_at_read_flag(args, &book, out, &read_cap)?,
    };
    if let Some(seq) = admitted_seq {
        out.at_prefix(&book, seq);
    } else if let Some(seq) = known_at {
        out.at_prefix(&book, seq);
    } else {
        out.at_book(&book)?;
    }
    let account = account_vid(book.context().book_id, code);
    if let Some(view) = &view {
        // The period's scope is judged before its issuances, transitions or
        // certificate are read; the pinned coordinate is judged again below.
        book.read_scope(who, &read_cap)??.admit_report(
            &ReportSelection::ExplainBalance {
                account,
                period: period.to_string(),
            },
            known_at,
        )??;
        known_at = Some(crate::issuance::reported_known_at(
            &book, &read_cap, view, period,
        )?);
    }
    if let Some(capability) = certify_cap.as_ref() {
        book.prepare_native_certificate_history(capability, known_at)?;
    } else if known_at.is_none() && page.is_none() {
        // As for `fa tb`: with the tail after the registers loaded, they serve
        // the balances shown beside the explanation (fa-nud8). A capability
        // that may not load it still gets them, from the journal.
        let _ = book.prepare_head_reads(who, &read_cap)?;
    }
    // Judged against the scope caveats before the query is constructed
    // (doctrine 8, fa-0x0): the explanation reaches its one period.
    book.read_scope(who, &read_cap)??.admit_report(
        &ReportSelection::ExplainBalance {
            account,
            period: period.to_string(),
        },
        known_at,
    )??;
    let explain_error = |error| explanation_selection_error(&book, &read_cap, code, period, error);
    let (ex, certificate) = if args.switch("--certify") || args.flag("--certificate-out").is_some()
    {
        let selection = ReportSelection::ExplainBalance {
            account,
            period: period.to_string(),
        };
        let certified = match requested_utc_ns {
            Some(instant) => book.certify_report_at_instant(&read_cap, selection, instant),
            None => book.certify_report(&read_cap, selection, known_at),
        }
        .map_err(explain_error)??;
        out.time_selection(certified.certificate.time_selection.as_ref());
        let ReportOutput::ExplainBalance(ex) = certified.report else {
            return Err(Fail::Internal(
                "explanation certification returned another report kind".into(),
            ));
        };
        (*ex, Some(certified.certificate))
    } else {
        (
            book.explain_balance(&read_cap, account, period, known_at)
                .map_err(explain_error)??,
            None,
        )
    };
    validate_balance_explanation_units(&ex, &units_at_known_at(&book, ex.known_at))?;
    let retained = certificate
        .as_ref()
        .zip(certify_cap.as_ref())
        .map(|(certificate, cap)| {
            notary::retain_report_certificate(&mut book, &ctx.files, args, certificate, cap)
        })
        .transpose()?;
    let digest = certificate
        .as_ref()
        .map(|certificate| hex(&certificate.digest));
    render_balance_explanation(out, &book, &ex, digest.as_deref(), &read_cap, page)?;
    if let (Some(certificate), Some((bytes, retained))) = (certificate.as_ref(), retained) {
        notary::emit_report_certificate(out, args, certificate, &bytes, &retained);
    }
    Ok(())
}

/// A summary account's refusal names the report that does total it. The fix
/// may consult today's chart only after the historical read has refused.
fn explanation_selection_error(
    book: &impl super::ReadSource,
    capability: &Capability,
    code: &str,
    period: &str,
    error: BookError,
) -> Fail {
    if !matches!(
        &error,
        BookError::Registers(fa_registers::RegisterError::InvalidSelection(_))
    ) {
        return error.into();
    }
    let Ok(Ok(scope)) = book.read_scope(capability.holder(), capability) else {
        return error.into();
    };
    if let Ok(Ok(accounts)) = scope.accounts()
        && accounts.iter().any(|row| row.code == code && !row.is_leaf)
    {
        return usage(
            format!(
                "account `{code}` is a summary account: an explanation lists one leaf account's postings, and a summary's balance is the roll-up of its leaves"
            ),
            format!(
                "fa tb --period {period} --summary --root {code} --json (the roll-up with its leaf drilldown), then explain one of its leaves"
            ),
        );
    }
    error.into()
}

/// Cells, released contributions, and historical changes can name different
/// units. Validate every one before retaining the explanation's certificate.
fn validate_balance_explanation_units(
    ex: &fa_registers::explain::BalanceExplanation,
    units: &fa_money::UnitRegistry,
) -> Result<(), Fail> {
    for unit in ex
        .cells
        .iter()
        .map(|cell| cell.key.unit_id)
        .chain(ex.pending.iter().map(|cell| cell.key.unit_id))
        .chain(
            ex.contributions
                .iter()
                .map(|contribution| contribution.unit_id),
        )
        .chain(ex.history.iter().map(|change| change.unit_id))
    {
        registered_unit_code(fa_money::UnitId(unit), units)?;
    }
    Ok(())
}

/// A page projects an already admitted, fully checked fold. It is never a
/// certificate. The cells describe the entire selection, including later pages.
fn balance_page(
    out: &Out,
    ex: &fa_registers::explain::BalanceExplanation,
    cap: &Capability,
    cells: Vec<Json>,
    offset: usize,
    render: impl Fn(u32, i128) -> Result<String, Fail>,
) -> Result<(), Fail> {
    const PAGE: usize = 4;
    let total = ex.contributions.len();
    if offset > 0 && (offset >= total || !offset.is_multiple_of(PAGE)) {
        return Err(usage(
            "invalid page boundary at this prefix",
            "start without --offset and follow next_offset at the returned known_at",
        ));
    }
    let end = offset.saturating_add(PAGE).min(total);
    let slice = &ex.contributions[offset..end];
    let legs = slice
        .iter()
        .map(|leg| {
            Ok(obj(vec![
                ("entry", s(format!("{:032x}", leg.entry.0))),
                ("ordinal", Json::Int(i128::from(leg.ordinal))),
                ("recorded_at", Json::Int(i128::from(leg.recorded_at.0))),
                ("effective_date", s(leg.effective_date.render())),
                ("side", s(side_name(leg.side))),
                ("amount", s(render(leg.unit_id, leg.mantissa)?)),
                ("column", s(leg.column.name())),
                ("entry_digest", s(hex(&leg.entry_digest))),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let code = &ex.account_row.code;
    let period = &ex.period;
    let next = (end < total).then_some(end);
    let mut actions = Vec::new();
    // Untrusted chart codes and period names stay in data. Only a simple
    // command token can be used as both a shell word and an MCP argument.
    let token = |v: &str| {
        !v.is_empty()
            && !v.starts_with('-')
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    if let Some(n) = next
        && token(code)
        && token(period)
    {
        actions.push((format!("fa explain balance {code} --period {period} --as-known-at {} --summary --offset {n} --json", ex.known_at.0),
            "Continue at this exact sequence. Check book, account, period and fold_digest before concatenating legs.".into()));
    }
    let reach = fa_policy::Reach {
        observes: fa_policy::Observes::At(ex.known_at),
        ..fa_policy::Reach::whole_book(true)
    };
    if fa_policy::reach(cap, &reach, None).is_ok()
        && let Some(first) = slice.first()
    {
        actions.push(entry_action(
            "entry",
            first.entry,
            ex.known_at,
            "Expand the first leg. Substitute another legs[].entry and check its entry_digest.",
        ));
    }
    out.event_with_actions(
        "balance_page",
        vec![
            ("account", s(code)),
            ("period", s(period)),
            ("known_at", Json::Int(i128::from(ex.known_at.0))),
            ("fold_digest", s(hex(&ex.fold_digest))),
            ("cells", Json::Arr(cells)),
            ("total_legs", Json::Int(total as i128)),
            ("offset", Json::Int(offset as i128)),
            (
                "next_offset",
                next.map_or(Json::Null, |n| Json::Int(n as i128)),
            ),
            ("legs", Json::Arr(legs)),
        ],
        "",
        &actions,
    );
    Ok(())
}

/// How a trial balance folded earlier versions of a unit into its latest: a
/// unit id, mapped to the id it was folded into and the factor that rescaled
/// its amounts.
type UnitFolds = std::collections::BTreeMap<u32, (u32, i128)>;

/// Per unit, (debits, credits).
type UnitSums = std::collections::BTreeMap<u32, (i128, i128)>;

/// The account's balance at the end of the explained period, as `fa tb
/// --period` shows it (every posting dated by the period's last day), and the
/// balance carried into it (every posting dated before its first day, as `fa
/// tb --period` shows it for the period before), with how the first folds
/// earlier versions of a unit (fa-t7qx). The carried-in rows are folded the
/// same way, into the units the closing balance is shown in; the closing rows
/// come folded and are only summed. An explanation covers one period's postings and these reach
/// earlier ones too, so a capability may be allowed the first and not these:
/// `None` then, and `None` for the carried-in balance alone when only that
/// is out of reach.
fn balances(
    out: &Out,
    book: &impl super::ReadSource,
    capability: &Capability,
    ex: &fa_registers::explain::BalanceExplanation,
) -> Result<Option<(UnitSums, Option<UnitSums>, UnitFolds)>, Fail> {
    let who = capability.holder();
    let at = Some(ex.known_at);
    let periods = [ex.period.clone()];
    let scope = book.read_scope(who, capability)??;
    let selection = TrialBalanceSelection::Periods(periods.to_vec());
    if scope.admit_report(&selection.into(), at)?.is_err() {
        return Ok(None);
    }
    let (mut tb, _) = scope.trial_balance_served_at(&periods, at)??;
    let mut folded = UnitFolds::new();
    if out.said.borrow().branch.is_none() {
        let state = book.book().unit_evolution_state_at(who, capability, at)??;
        for conversion in fa_registers::consolidate_trial_balance_unit_versions(&mut tb, &state)
            .map_err(BookError::from)?
        {
            folded.insert(
                conversion.from_unit.0,
                (conversion.to_unit.0, conversion.factor),
            );
        }
    }
    let of_account = |rows: Vec<fa_registers::TbRow>| {
        rows.into_iter()
            .filter(|row| row.account == ex.account)
            .map(|row| (row.unit_id, row.debits, row.credits))
            .collect::<Vec<_>>()
    };
    let closing = fold_units(of_account(tb.rows), &UnitFolds::new())?;
    let start = scope
        .period_at(&ex.period, at)??
        .ok_or_else(|| {
            Fail::Internal(format!(
                "explain balance: period {} is not in the book at the explained snapshot",
                ex.period
            ))
        })?
        .start;
    let opening = match start.0.checked_sub(1) {
        None => Some(UnitSums::new()),
        Some(day) => match scope.balance_as_of(fa_time::DateDay(day), at)? {
            Ok(tb) => Some(fold_units(of_account(tb.rows), &folded)?),
            Err(_) => None,
        },
    };
    Ok(Some((closing, opening, folded)))
}

/// Rows summed per unit, each earlier version of a unit folded into its
/// latest by its factor, as `fa tb --period` folds them.
fn fold_units(
    rows: impl IntoIterator<Item = (u32, i128, i128)>,
    folded: &UnitFolds,
) -> Result<UnitSums, Fail> {
    let overflow = || Fail::Internal("explain balance: a balance overflows".into());
    let mut sums = UnitSums::new();
    for (unit, debits, credits) in rows {
        let (into, factor) = folded.get(&unit).copied().unwrap_or((unit, 1));
        let sum = sums.entry(into).or_insert((0, 0));
        sum.0 = debits
            .checked_mul(factor)
            .and_then(|d| sum.0.checked_add(d))
            .ok_or_else(overflow)?;
        sum.1 = credits
            .checked_mul(factor)
            .and_then(|c| sum.1.checked_add(c))
            .ok_or_else(overflow)?;
    }
    sums.retain(|_, (debits, credits)| *debits != 0 || *credits != 0);
    Ok(sums)
}

/// `closing` less every part, per unit, leaving out a unit with nothing in
/// either column. The closing balance holds every posting a part holds, so a
/// unit only a part has is a defect in the fold.
fn remainder(closing: &UnitSums, parts: &[&UnitSums]) -> Result<UnitSums, Fail> {
    let overflow = || Fail::Internal("explain balance: a balance overflows".into());
    let mut left = closing.clone();
    for part in parts {
        for (unit, (debits, credits)) in *part {
            let Some(row) = left.get_mut(unit) else {
                return Err(Fail::Internal(format!(
                    "explain balance: unit {unit} is posted by the end of the period but has no balance there"
                )));
            };
            row.0 = row.0.checked_sub(*debits).ok_or_else(overflow)?;
            row.1 = row.1.checked_sub(*credits).ok_or_else(overflow)?;
        }
    }
    left.retain(|_, (debits, credits)| *debits != 0 || *credits != 0);
    Ok(left)
}

/// Original and replay share the exact contribution and history rendering.
pub(crate) fn render_balance_explanation(
    out: &Out,
    book: &impl super::ReadSource,
    ex: &fa_registers::explain::BalanceExplanation,
    certificate: Option<&str>,
    capability: &Capability,
    page: Option<usize>,
) -> Result<(), Fail> {
    let render_units = super::units_at_known_at(book.book(), ex.known_at);
    let units = render_units.as_ref();
    validate_balance_explanation_units(ex, units)?;
    out.known_at(ex.known_at);
    out.effective(format!("period:{}", ex.period));
    let account = &ex.account_row;
    let render = |unit: u32, m: i128| render_amount(Amount::new(fa_money::UnitId(unit), m), units);
    let unit_name = |unit: u32| registered_unit_spelling(fa_money::UnitId(unit), units);
    let type_name = AccountType(account.account_type).name().unwrap_or("?");
    let reasons =
        ReasonCodes::embedded().map_err(|e| Fail::Internal(format!("reason_codes.toml: {e}")))?;
    // One row per unit with both columns, like a materialized register row.
    let mut by_unit: std::collections::BTreeMap<u32, [i128; 6]> = std::collections::BTreeMap::new();
    for c in &ex.cells {
        let row = by_unit.entry(c.key.unit_id).or_insert([0; 6]);
        row[0] = c.debits;
        row[1] = c.credits;
        row[2] = i128::from(c.entry_count);
    }
    for c in &ex.pending {
        let row = by_unit.entry(c.key.unit_id).or_insert([0; 6]);
        row[3] = c.debits;
        row[4] = c.credits;
        row[5] = i128::from(c.entry_count);
    }
    // Prepare every amount before emitting either format. In particular,
    // a corrupt later contribution must not follow a partial human report.
    let cells: Vec<Json> = by_unit
        .iter()
        .map(|(u, [d, c, n, pd, pc, pn])| {
            Ok(obj(vec![
                ("unit", s(unit_name(*u)?)),
                ("debits", s(render(*u, *d)?)),
                ("credits", s(render(*u, *c)?)),
                ("net", s(render(*u, d - c)?)),
                ("entry_count", Json::Int(*n)),
                ("debits_pending", s(render(*u, *pd)?)),
                ("credits_pending", s(render(*u, *pc)?)),
                ("pending_count", Json::Int(*pn)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    if let Some(offset) = page {
        return balance_page(out, ex, capability, cells, offset, render);
    }
    // (unit, debits, credits, net): at the end of the period, carried into
    // it, and posted within it by other periods.
    let shown = |rows: &UnitSums| -> Result<Vec<[String; 4]>, Fail> {
        rows.iter()
            .map(|(&unit, &(debits, credits))| {
                let net = super::tb_net(&account.code, debits, credits)?;
                Ok([
                    unit_name(unit)?,
                    render(unit, debits)?,
                    render(unit, credits)?,
                    render(unit, net)?,
                ])
            })
            .collect()
    };
    type Shown = Option<Vec<[String; 4]>>;
    let (closing, opening, others): (Shown, Shown, Shown) =
        match balances(out, book, capability, ex)? {
            None => (None, None, None),
            Some((closing, opening, folded)) => {
                let movement = fold_units(
                    by_unit.iter().map(|(&unit, row)| (unit, row[0], row[1])),
                    &folded,
                )?;
                let others = opening
                    .as_ref()
                    .map(|opening| remainder(&closing, &[opening, &movement]))
                    .transpose()?;
                (
                    Some(shown(&closing)?),
                    opening.as_ref().map(shown).transpose()?,
                    others.as_ref().map(shown).transpose()?,
                )
            }
        };
    let cells_json = |rows: &[[String; 4]]| {
        Json::Arr(
            rows.iter()
                .map(|[unit, debits, credits, net]| {
                    obj(vec![
                        ("unit", s(unit)),
                        ("debits", s(debits)),
                        ("credits", s(credits)),
                        ("net", s(net)),
                    ])
                })
                .collect(),
        )
    };
    let contributions: Vec<Json> = ex
        .contributions
        .iter()
        .map(|c| {
            Ok(obj(vec![
                ("entry", s(format!("{:032x}", c.entry.0))),
                ("entry_digest", s(hex(&c.entry_digest))),
                ("class", s(c.class.name().unwrap_or("?"))),
                ("effective_date", s(c.effective_date.render())),
                ("recorded_at", Json::Int(i128::from(c.recorded_at.0))),
                ("ordinal", Json::Int(i128::from(c.ordinal))),
                ("side", s(side_name(c.side))),
                ("amount", s(render(c.unit_id, c.mantissa)?)),
                ("column", s(c.column.name())),
                (
                    "released_at",
                    c.released_at
                        .map_or(Json::Null, |r| Json::Int(i128::from(r.0))),
                ),
                (
                    "resolves",
                    c.resolves
                        .map_or(Json::Null, |v| s(format!("{:032x}", v.0))),
                ),
                (
                    "supersedes",
                    Json::Arr(
                        c.supersedes
                            .iter()
                            .map(|l| lineage_json(l, &reasons))
                            .collect(),
                    ),
                ),
                (
                    "evidence",
                    Json::Arr(
                        c.evidence
                            .iter()
                            .map(|e| {
                                obj(vec![
                                    ("document_oid", s(hex(&e.document_oid.0))),
                                    ("doc_commit", s(hex(&e.doc_commit))),
                                    ("role", Json::Int(i128::from(e.role))),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    let history: Vec<Json> = ex
        .history
        .iter()
        .map(|h| {
            Ok(obj(vec![
                ("recorded_at", Json::Int(i128::from(h.recorded_at.0))),
                ("unit", s(unit_name(h.unit_id)?)),
                ("debits", s(render(h.unit_id, h.debits)?)),
                ("credits", s(render(h.unit_id, h.credits)?)),
                ("debits_pending", s(render(h.unit_id, h.debits_pending)?)),
                ("credits_pending", s(render(h.unit_id, h.credits_pending)?)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    if out.json {
        // One concrete starting point, even on a large account. Contributions
        // retain every leg and digest. Never expand a scoped period read into
        // a suggestion for an unauthorized whole-book lookup.
        let mut actions = Vec::new();
        let reach = fa_policy::Reach {
            observes: fa_policy::Observes::At(ex.known_at),
            ..fa_policy::Reach::whole_book(true)
        };
        if out.said.borrow().branch.is_none()
            && fa_policy::reach(capability, &reach, None).is_ok()
            && let Some(latest) = ex
                .contributions
                .iter()
                .max_by_key(|leg| (leg.recorded_at, leg.entry, leg.ordinal))
        {
            actions.push(entry_action("entry", latest.entry, ex.known_at,
                "Inspect a latest contributing entry. Substitute any contributions[].entry and compare entry_digest."));
            actions.push(entry_action(
                "lineage",
                latest.entry,
                ex.known_at,
                "Trace its corrections and net effect at this same prefix.",
            ));
        }
        if let Some(oid) = certificate {
            actions.push((
                format!("fa replay C:{oid} --json"),
                "Reproduce this certified explanation in the same book. Independently check its account, period, sequence and fold_digest.".into(),
            ));
        }
        out.emit_event(
            "balance_explained",
            vec![
                ("account", s(&account.code)),
                ("account_vid", s(format!("{:032x}", account.vid.0))),
                ("name", s(&account.name)),
                ("type", s(type_name)),
                ("period", s(&ex.period)),
                ("known_at", Json::Int(i128::from(ex.known_at.0))),
                (
                    "watermark",
                    ex.watermark
                        .map_or(Json::Null, |w| Json::Int(i128::from(w.0))),
                ),
                ("fold_digest", s(hex(&ex.fold_digest))),
                ("certificate", certificate.map_or(Json::Null, s)),
                ("cells", Json::Arr(cells)),
                ("closing", closing.as_deref().map_or(Json::Null, cells_json)),
                ("opening", opening.as_deref().map_or(Json::Null, cells_json)),
                (
                    "other_periods",
                    others.as_deref().map_or(Json::Null, cells_json),
                ),
                ("contributions", Json::Arr(contributions)),
                ("history", Json::Arr(history)),
                (
                    "last_changed_at",
                    ex.last_changed_at()
                        .map_or(Json::Null, |w| Json::Int(i128::from(w.0))),
                ),
            ],
            "",
            &actions,
            certificate,
        );
        return Ok(());
    }
    out.line(format!(
        "movement of {} {} ({type_name}) in {} · known at {} · fold digest {} · watermark {}",
        account.code,
        account.name,
        ex.period,
        ex.known_at.0,
        hex(&ex.fold_digest[..8]),
        ex.watermark.map_or("none".to_string(), |w| w.0.to_string())
    ));
    // Shown with the closing balance: what they reveal is in that one too.
    let nets = |rows: &[[String; 4]]| {
        rows.iter()
            .map(|[_, _, _, net]| net.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    match (&closing, &opening) {
        (None, _) => {}
        (Some(_), None) => out.line(format!(
            "balance carried into {}: not shown, because this capability cannot read the earlier periods it includes",
            ex.period
        )),
        (Some(_), Some(rows)) if rows.is_empty() => out.line(format!(
            "balance carried into {}: none, nothing is posted before it",
            ex.period
        )),
        (Some(_), Some(rows)) => out.line(format!(
            "balance carried into {}, every posting dated before it: {} (debits minus credits)",
            ex.period,
            nets(rows)
        )),
    }
    if let Some(rows) = others.as_ref().filter(|rows| !rows.is_empty()) {
        out.line(format!(
            "posted within {} by other periods (special periods share its days): {} (debits minus credits)",
            ex.period,
            nets(rows)
        ));
    }
    out.line(match &closing {
        None => format!(
            "balance at the end of {}: not shown, because this capability cannot read the earlier periods it includes",
            ex.period
        ),
        Some(rows) if rows.is_empty() => {
            format!("balance at the end of {}: none, nothing is posted by then", ex.period)
        }
        Some(rows) => format!(
            "balance at the end of {}, every earlier period included: {} (debits minus credits, as fa tb --period {} shows it)",
            ex.period,
            rows.iter()
                .map(|[_, _, _, net]| net.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            ex.period
        ),
    });
    // Only an account no leg ever touched in this period is empty: a
    // reservation released since still has its legs and its history.
    if ex.contributions.is_empty() {
        out.line(format!("no legs on this account in {}", ex.period));
        return Ok(());
    }
    if by_unit.is_empty() {
        out.line("nothing posted or pending: every leg below is a released reservation");
    } else {
        out.line(out.style().header(&format!(
            "{:<6} {:>20} {:>20} {:>20} {:>7} {:>20} {:>20}",
            "unit",
            "posted debits",
            "posted credits",
            "net",
            "entries",
            "pending debits",
            "pending credits"
        )));
        for (u, [d, c, n, pd, pc, _]) in &by_unit {
            out.line(format!(
                "{:<6} {:>20} {:>20} {:>20} {:>7} {:>20} {:>20}",
                unit_name(*u)?,
                render(*u, *d)?,
                render(*u, *c)?,
                render(*u, d - c)?,
                n,
                render(*u, *pd)?,
                render(*u, *pc)?
            ));
        }
    }
    out.line("contributions (by recorded sequence)");
    out.line(out.style().header(&format!(
        "{:>9} {:<32} {:>3} {:<12} {:<10} {:<6} {:>20} column",
        "recorded", "entry", "leg", "class", "effective", "side", "amount"
    )));
    for c in &ex.contributions {
        out.line(format!(
            "{:>9} {:<32} {:>3} {:<12} {:<10} {:<6} {:>20} {}{}",
            c.recorded_at.0,
            format!("{:032x}", c.entry.0),
            c.ordinal,
            c.class.name().unwrap_or("?"),
            c.effective_date.render(),
            side_name(c.side),
            render(c.unit_id, c.mantissa)?,
            c.column.name(),
            c.released_at
                .map_or(String::new(), |r| format!(" at {}", r.0))
        ));
    }
    if let Some(last) = ex.last_changed_at() {
        out.line(format!("last changed at recorded sequence {}", last.0));
    }
    Ok(())
}
