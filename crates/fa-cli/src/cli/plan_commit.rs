//! Portable posting/replacement plan encoding, `fa commit`, stale-plan
//! replanning, posted-entry emission, and bounded review-file I/O
//! (extracted from `cli.rs`, `fa-r8zg.5`).

use std::io::{Read, Write};

use fa::book::Book;
use fa::{
    MAX_ALLOCATION_REVIEW_BYTES, MAX_BALANCE_ALLOCATION_REVIEW_BYTES, MAX_PLAN_BYTES,
    MAX_REPLACEMENT_REVIEW_BYTES, MAX_SETTLEMENT_GROUP_REVIEW_BYTES, MAX_SETTLEMENT_REVIEW_BYTES,
    PostPlan, ReplacementPlan, ReplacementReview,
};
use fa_journal::{Capability, Posted, Refusal};
use fa_model::{ControlPayload, Disposition, EntryClass, EntryOrigin, EntryPayload};
use fa_money::{Amount, Side};
use fa_registry::reason_codes::{Reason, ReasonCodes};
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::json::{Json, obj, s};
use crate::verbs::Condition;

use super::{
    Ctx, Fail, Files, OPERATOR_PLAN_GUIDANCE, Out, Stdin, batch_plan, commit_grants,
    confirm_plan_digest, gate, hex, lineage_json, operator_command, plan_dimensions_json,
    plan_dimensions_text, quoted_argument, registered_unit_code, render_amount, side_name, usage,
    verify_confirm_plan,
};

/// A plan is portable canonical bytes, never an authority token supplied by
/// the caller. Decode only within its format bound before the kernel checks
/// its book authentication, capability binding, and current snapshot.
enum CommitPlan {
    Post(Box<PostPlan>),
    Replacement(Box<ReplacementPlan>),
    Batch(Box<fa::BatchPlan>),
}

/// Public citation heads only. No document lookup, text or mutable review state.
pub(super) fn evidence_heads(proposal: &EntryPayload) -> Json {
    Json::Arr(
        proposal
            .evidence
            .iter()
            .map(|e| {
                obj(vec![
                    ("document_oid", s(hex(&e.document_oid.0))),
                    ("doc_commit", s(hex(&e.doc_commit))),
                    ("role", Json::Int(i128::from(e.role))),
                ])
            })
            .collect(),
    )
}

/// The rule a derived entry comes from, as the `plan_rule_origin` shape and
/// as a line of text.
pub(super) fn rule_origin(proposal: &EntryPayload) -> Option<(Json, String)> {
    let EntryOrigin::Rule {
        rule_version_oid,
        event_ref,
        inputs_digest,
    } = &proposal.origin
    else {
        return None;
    };
    let rule = hex(&rule_version_oid.0);
    let event = format!("{:032x}", event_ref.0);
    let inputs = hex(inputs_digest);
    let line = format!("Rule {rule} over event {event}; inputs {inputs}");
    let json = obj(vec![
        ("ir_digest", s(rule)),
        ("event", s(event)),
        ("inputs_digest", s(inputs)),
    ]);
    Some((json, line))
}

/// The amounts in the book's own currency that a valued entry retains, as the
/// `plan_valuation` shape; null for an entry without them.
pub(super) fn valuation_json(
    proposal: &EntryPayload,
    units: &fa_money::UnitRegistry,
) -> Result<Json, Fail> {
    let Some(totals) = &proposal.base_totals else {
        return Ok(Json::Null);
    };
    let unit = fa_money::UnitId(totals.unit_id);
    let law = fa::FxLawId::from_oid(&totals.fx_law_oid)
        .ok_or_else(|| Fail::Internal("admitted plan has an unknown FX law".into()))?;
    let amounts = proposal
        .legs
        .iter()
        .enumerate()
        .map(|(ordinal, leg)| {
            let amount = leg
                .base_amount
                .ok_or_else(|| Fail::Internal("admitted valued plan has an unvalued leg".into()))?;
            Ok(obj(vec![
                ("ordinal", Json::Int(ordinal as i128)),
                ("base_amount", s(render_amount(amount, units)?)),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    Ok(obj(vec![
        ("base_unit", s(registered_unit_code(unit, units)?)),
        ("law", s(law.name())),
        ("law_oid", s(hex(&totals.fx_law_oid.0))),
        (
            "debits",
            s(render_amount(Amount::new(unit, totals.debits), units)?),
        ),
        (
            "credits",
            s(render_amount(Amount::new(unit, totals.credits), units)?),
        ),
        ("legs", Json::Arr(amounts)),
    ]))
}

/// The reservation an entry resolves and how.
pub(super) fn resolution(proposal: &EntryPayload) -> (Option<VId>, Option<&'static str>) {
    let pending = proposal.pending.as_ref();
    let resolves = pending
        .and_then(|pending| pending.resolution_of.as_ref())
        .map(|target| target.vid);
    let disposition = pending
        .and_then(|pending| pending.disposition.as_ref())
        .map(|disposition| match disposition {
            Disposition::Posts { .. } => "posts",
            Disposition::Voids => "voids",
            Disposition::Expires { .. } => "expires",
        });
    (resolves, disposition)
}

/// The law and rate of a proportional post, as the `plan_proportional_post`
/// shape and as a line of text.
pub(super) fn proportional_post(
    book: &Book,
    proposal: &EntryPayload,
) -> Result<Option<(Json, String)>, Fail> {
    let Some((law, rate)) = book.proportional_post_basis(proposal)? else {
        return Ok(None);
    };
    let source_ordinals = match proposal
        .pending
        .as_ref()
        .and_then(|pending| pending.disposition.as_ref())
    {
        Some(Disposition::Posts { source_ordinals }) => source_ordinals
            .iter()
            .map(|ordinal| Json::Int(i128::from(*ordinal)))
            .collect(),
        _ => Vec::new(),
    };
    let line = format!(
        "Proportional post: {} v{} at exact rate {}/{}; unposted held amounts are released",
        law.name(),
        law.version(),
        rate.numerator(),
        rate.denominator(),
    );
    let json = obj(vec![
        ("law", s(law.name())),
        ("version", Json::Int(i128::from(law.version()))),
        ("rate_numerator", s(rate.numerator().to_string())),
        ("rate_denominator", s(rate.denominator().to_string())),
        ("source_ordinals", Json::Arr(source_ordinals)),
    ]);
    Ok(Some((json, line)))
}

/// The lot law that priced a disposal's cost relief (fa-0hs4.9), as the
/// `plan_lot_disposal` shape and as a line of text. `code_of` names an account.
pub(super) fn lot_disposal(
    proposal: &EntryPayload,
    units: &fa_money::UnitRegistry,
    code_of: impl Fn(VId) -> Option<String>,
) -> Result<Option<(Json, String)>, Fail> {
    let Some(basis) = proposal
        .lot_disposal_basis()
        .map_err(|error| Fail::Internal(format!("admitted plan lot-disposal basis: {error}")))?
    else {
        return Ok(None);
    };
    let account = code_of(basis.account).ok_or_else(|| {
        Fail::Internal(format!(
            "admitted lot disposal names a missing account {:032x}",
            basis.account.0
        ))
    })?;
    let quantity = render_amount(basis.quantity, units)?;
    let line = format!(
        "Lot disposal: {quantity} from {account} under {} ({}, {} rounding) over the lots recorded through sequence {}; policy entry {:032x}",
        basis.law.name(),
        basis.regime.as_str(),
        basis.rounding_law.name(),
        basis.known_at.0,
        basis.policy.vid.0,
    );
    let json = obj(vec![
        ("account", s(account)),
        ("account_vid", s(format!("{:032x}", basis.account.0))),
        ("quantity", s(quantity)),
        ("law", s(basis.law.name())),
        ("regime", s(basis.regime.as_str())),
        ("rounding_law", s(basis.rounding_law.name())),
        ("known_at", Json::Int(i128::from(basis.known_at.0))),
        ("policy_entry", s(format!("{:032x}", basis.policy.vid.0))),
        ("policy_digest", s(hex(&basis.policy.entry_digest))),
    ]);
    Ok(Some((json, line)))
}

/// What an entry supersedes: each link as the `lineage` shape and as a line
/// of text.
pub(super) fn supersession(proposal: &EntryPayload) -> Result<(Json, Vec<String>), Fail> {
    let reasons =
        ReasonCodes::embedded().map_err(|e| Fail::Internal(format!("reason_codes.toml: {e}")))?;
    let mut lines = Vec::new();
    let mut links = Vec::new();
    for link in &proposal.supersession {
        let reason = reasons
            .get("supersession", link.reason_code)
            .map_or("unregistered historical reason", |reason| {
                reason.name.as_str()
            });
        lines.push(format!(
            "{:?} {:032x}; reason {} ({reason})",
            link.kind, link.target.vid.0, link.reason_code,
        ));
        links.push(lineage_json(link, &reasons));
    }
    Ok((Json::Arr(links), lines))
}

/// The `warnings` and `unchecked` fields of a dry run or a review.
pub(super) fn plan_warnings_json(warned: &fa::PlanWarnings) -> (Json, Json) {
    let warnings = warned
        .warnings
        .iter()
        .map(|warning| {
            let legs = warning
                .legs
                .iter()
                .map(|leg| Json::Int(i128::from(*leg)))
                .collect();
            let entries = warning
                .entries
                .iter()
                .map(|vid| s(format!("{:032x}", vid.0)))
                .collect();
            obj(vec![
                ("kind", s(warning.kind.name())),
                ("legs", Json::Arr(legs)),
                ("entries", Json::Arr(entries)),
                ("message", s(&warning.message)),
            ])
        })
        .collect();
    let unchecked = warned
        .unchecked
        .iter()
        .map(|(kind, reason)| obj(vec![("kind", s(kind.name())), ("reason", s(reason))]))
        .collect();
    (Json::Arr(warnings), Json::Arr(unchecked))
}

fn read_post_plan(files: &Files, path: &str) -> Result<CommitPlan, Fail> {
    let bytes = read_bounded_plan_bytes(
        files,
        path,
        b"FA-",
        "PostEntry, Replace or PostBatch",
        fa::MAX_BATCH_PLAN_BYTES.max(MAX_PLAN_BYTES),
    )?;
    let decoded = if bytes.starts_with(fa::BatchPlan::MAGIC) {
        fa::BatchPlan::decode(&bytes).map(|plan| CommitPlan::Batch(Box::new(plan)))
    } else if bytes.starts_with(ReplacementPlan::MAGIC) {
        ReplacementPlan::decode(&bytes).map(|plan| CommitPlan::Replacement(Box::new(plan)))
    } else {
        PostPlan::decode(&bytes).map(|plan| CommitPlan::Post(Box::new(plan)))
    };
    decoded.map_err(|e| {
        usage(
            format!("{path} is not a canonical posting plan: {e}"),
            "use the complete binary plan file or bytes hex string from a successful --dry-run",
        )
    })
}

/// Both plan transports accept their existing canonical binary form and
/// its complete hex encoding. Bound allocation before either codec runs.
pub(crate) fn read_plan_bytes(
    files: &Files,
    path: &str,
    domain: &[u8],
    kind: &str,
) -> Result<Vec<u8>, Fail> {
    read_bounded_plan_bytes(files, path, domain, kind, MAX_PLAN_BYTES)
}

pub(crate) fn read_bounded_plan_bytes(
    files: &Files,
    path: &str,
    domain: &[u8],
    kind: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, Fail> {
    let limit = max_bytes * 2 + 2; // hex, optionally followed by CRLF
    let read = |reader: &mut dyn Read| -> Result<Vec<u8>, Fail> {
        let mut bytes = Vec::new();
        reader
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| {
                usage(
                    format!("{path}: {e}"),
                    "pass a readable plan file or - for stdin",
                )
            })?;
        Ok(bytes)
    };
    let bytes = if path == "-" {
        match &files.stdin {
            Stdin::Forwarded(bytes) => {
                if bytes.len() > limit {
                    return Err(usage(
                        "plan input exceeds its bounded wire size",
                        "pass the complete plan bytes from a successful --dry-run",
                    ));
                }
                bytes.clone()
            }
            Stdin::Missing => {
                return Err(usage(
                    "- names plan stdin, but no bytes reached the command",
                    "forward the plan event's bytes string, or pass its saved plan file",
                ));
            }
            Stdin::Process => read(&mut std::io::stdin().lock())?,
        }
    } else {
        let mut file = std::fs::File::open(files.resolve(path)).map_err(|e| {
            usage(
                format!("{path}: {e}"),
                "pass the plan file saved with --dry-run --plan-out",
            )
        })?;
        read(&mut file)?
    };
    if bytes.len() > limit {
        return Err(usage(
            "plan input exceeds its bounded wire size",
            "pass the complete plan bytes from a successful --dry-run",
        ));
    }
    if bytes.starts_with(domain) {
        if bytes.len() > max_bytes {
            return Err(usage(
                "plan exceeds its bounded input size",
                "pass the complete plan bytes from a successful --dry-run",
            ));
        }
        return Ok(bytes);
    }
    let Some(text) = std::str::from_utf8(&bytes)
        .ok()
        .map(str::trim)
        .filter(|text| {
            !text.is_empty() && text.len() % 2 == 0 && text.bytes().all(|b| b.is_ascii_hexdigit())
        })
    else {
        return Err(usage(
            format!("expected a canonical binary {kind} plan or its complete hex encoding"),
            "pass --plan <file> or forward the plan event's bytes string on stdin with --plan -",
        ));
    };
    if text.len() / 2 > max_bytes {
        return Err(usage(
            "plan exceeds its canonical format limit",
            "pass the complete plan bytes from a successful --dry-run",
        ));
    }
    let decoded = text
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digits = std::str::from_utf8(pair)
                .map_err(|_| usage("invalid plan hex", "pass the complete plan bytes string"))?;
            u8::from_str_radix(digits, 16)
                .map_err(|_| usage("invalid plan hex", "pass the complete plan bytes string"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(decoded)
}

pub(crate) fn write_new_output_file(
    files: &Files,
    path: &str,
    bytes: &[u8],
    what: &str,
    flag: &str,
) -> Result<(), Fail> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(files.resolve(path)).map_err(|e| {
        usage(
            format!("cannot create {what} file {path}: {e}"),
            format!("choose a new {flag} path; an existing file is never overwritten"),
        )
    })?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|e| {
        Fail::Environment(format!(
            "could not finish {what} file {path}: {e}; preserve the partial file and retry with a new output path"
        ))
    })
}

pub(crate) fn write_post_plan(files: &Files, path: &str, bytes: &[u8]) -> Result<(), Fail> {
    if path.is_empty() || path == "-" {
        return Err(usage(
            "--plan-out names a new file; - is not an output file",
            "omit --plan-out or use --dry-run to receive the complete plan bytes as hex on stdout",
        ));
    }
    write_new_output_file(files, path, bytes, "plan", "--plan-out")
}

/// A Reclassification's net effect for its plan: the target plus this
/// entry's delta per (account, unit), the `Reclassifies` netting law
/// (supersession_kinds.toml; bead fa-xvba), sorted by account code. Earlier
/// reclassifications of the same target are not netted here: they may move
/// amounts into accounts this caller does not reach, and `fa explain
/// lineage` shows the whole component under read authority. `None` for
/// every other class.
fn reclass_net_effect(
    book: &Book,
    reader: &Capability,
    proposal: &EntryPayload,
    accounts: &std::collections::BTreeMap<VId, fa_journal::AccountRow>,
) -> Result<Option<(Json, Vec<String>)>, Fail> {
    let target = match proposal.supersession.first() {
        Some(link) if proposal.class == EntryClass::RECLASSIFICATION => link.target.vid,
        _ => return Ok(None),
    };
    let Some((entry, _)) = (match book.read_entry(reader, target)? {
        Ok(found) => found,
        Err(_) => return Ok(None),
    }) else {
        return Ok(None);
    };
    let overflow = || Fail::Internal("a reclassification's net effect overflows i128".into());
    let mut cells: std::collections::BTreeMap<(VId, fa_money::UnitId), (i128, i128)> =
        std::collections::BTreeMap::new();
    for leg in entry.proposal.legs.iter().chain(&proposal.legs) {
        let cell = cells
            .entry((leg.account_ref, leg.amount.unit))
            .or_insert((0, 0));
        let total = if leg.side == Side::Debit {
            &mut cell.0
        } else {
            &mut cell.1
        };
        *total = total
            .checked_add(leg.amount.mantissa)
            .ok_or_else(overflow)?;
    }
    let units = &book.context().units;
    let mut rows = Vec::with_capacity(cells.len());
    for ((account, unit), (debits, credits)) in cells {
        let (code, name) = accounts
            .get(&account)
            .map_or(("?", "?"), |row| (row.code.as_str(), row.name.as_str()));
        let net = render_amount(
            Amount::new(unit, debits.checked_sub(credits).ok_or_else(overflow)?),
            units,
        )?;
        rows.push((
            (code.to_string(), unit),
            obj(vec![
                ("account", s(code)),
                ("account_vid", s(format!("{:032x}", account.0))),
                ("account_name", s(name)),
                ("unit", s(registered_unit_code(unit, units)?)),
                (
                    "debits",
                    s(render_amount(Amount::new(unit, debits), units)?),
                ),
                (
                    "credits",
                    s(render_amount(Amount::new(unit, credits), units)?),
                ),
                ("net", s(&net)),
            ]),
            format!("  {code} ({name}) net {net}"),
        ));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let (json, human): (Vec<Json>, Vec<String>) = rows
        .into_iter()
        .map(|(_, json, human)| (json, human))
        .unzip();
    Ok(Some((Json::Arr(json), human)))
}

pub(crate) fn emit_post_plan(
    out: &Out,
    book: &Book,
    files: &Files,
    args: &Args,
    plan: &PostPlan,
    capability: &Capability,
) -> Result<(), Fail> {
    let certificate = plan.certificate();
    let proposal = plan.proposal();
    let rule_derived = matches!(&plan.intent().proposal().origin, EntryOrigin::Rule { .. });
    let derivation = rule_origin(proposal);
    let reverse_on = fa_journal::schedule::auto_reverse(proposal)
        .map_err(|error| Fail::Internal(format!("admitted plan reversal schedule: {error}")))?
        .map(|(date, _)| date);
    let encode_error = |e| Fail::Internal(format!("encode the admitted post plan: {e}"));
    let bytes = plan.canonical_bytes().map_err(encode_error)?;
    let plan_digest = hex(&plan.digest().map_err(encode_error)?);
    let certificate_digest = hex(&certificate.digest().map_err(encode_error)?);
    // Display-only chart lookups, reclassification net-effect preview, and
    // duplicate-scan warnings read other book objects. A launch-bound session's
    // own token decides whether it may; the embedded posture's operator acts
    // with the owner's authority, so it reads as the planning principal without
    // widening the plan's committed capability.
    let embedded_reader;
    let reader = if out.is_bound() {
        capability
    } else {
        embedded_reader = Capability::embedded(capability.holder(), &["read"])
            .map_err(|e| Fail::Internal(format!("the embedded read capability: {e}")))?;
        &embedded_reader
    };
    let accounts: std::collections::BTreeMap<_, _> = match book.accounts(reader)? {
        Ok(rows) => rows.into_iter().map(|a| (a.vid, a)).collect(),
        Err(_) if capability.holds(fa_policy::Op::Post) => std::collections::BTreeMap::new(),
        Err(refusal) => return Err(refusal.into()),
    };
    // fa-o9b7: the deadline this exact plan commits, from the book's latest
    // clock record at its snapshot.
    let (deadline, deadline_utc_ns) = hold_deadline(
        book,
        reader,
        timeout_of(proposal),
        CommitSeq(certificate.snapshot_seq.0.saturating_add(1)),
    )?;
    let mut human_legs = Vec::new();
    let legs = proposal
        .legs
        .iter()
        .enumerate()
        .map(|(ordinal, leg)| {
            let fallback_code = format!("{:032x}", leg.account_ref.0);
            let (code, name) = accounts
                .get(&leg.account_ref)
                .map_or((fallback_code.as_str(), ""), |a| {
                    (a.code.as_str(), a.name.as_str())
                });
            let amount = render_amount(leg.amount, &book.context().units)?;
            let side = side_name(leg.side);
            let label = if name.is_empty() {
                code.to_string()
            } else {
                format!("{code} ({name})")
            };
            human_legs.push(format!(
                "  {ordinal}: {side} {label} {amount}{base}{}",
                plan_dimensions_text(&leg.dimension_set),
                base = leg
                    .base_amount
                    .map(|amount| render_amount(amount, &book.context().units))
                    .transpose()?
                    .map_or_else(String::new, |amount| format!("; functional {amount}")),
            ));
            Ok(obj(vec![
                ("ordinal", Json::Int(ordinal as i128)),
                ("account", s(code)),
                ("account_vid", s(format!("{:032x}", leg.account_ref.0))),
                ("side", s(side)),
                ("amount", s(amount)),
                ("dimensions", plan_dimensions_json(&leg.dimension_set)),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let balancing = fa_journal::limit::balancing_request(plan.intent().proposal())
        .map_err(|error| Fail::Internal(format!("admitted plan balancing request: {error}")))?
        .map(|(ordinal, requested)| {
            let leg = proposal.legs.get(usize::from(ordinal)).ok_or_else(|| {
                Fail::Internal("admitted balancing plan lost its selected leg".into())
            })?;
            Ok::<_, Fail>((
                ordinal,
                render_amount(
                    Amount::new(leg.amount.unit, requested),
                    &book.context().units,
                )?,
                render_amount(leg.amount, &book.context().units)?,
            ))
        })
        .transpose()?;
    let valuation = valuation_json(proposal, &book.context().units)?;
    let net_effect = reclass_net_effect(book, reader, proposal, &accounts)?;
    let (application, application_lines) = crate::application::review(proposal)?;
    let (fx_differences, fx_difference_lines) = crate::fx::settlement_difference_review(proposal)?;
    // What journal-entry testing would flag, said before the commit (plan
    // §5.1, fa-d5un): data only, never a refusal or a change to the plan.
    let warned = book.plan_warnings(plan, reader)?;
    let (warnings, unchecked) = plan_warnings_json(&warned);
    let decision_cards = Json::Arr(
        warned
            .decision_cards
            .iter()
            .map(|dc| {
                obj(vec![
                    ("procedure", s(&dc.procedure)),
                    ("policy_epoch", s(hex(&dc.policy_epoch))),
                    ("chosen_action", s(&dc.card.chosen.action)),
                    ("fallback_action", s(&dc.card.fallback.action)),
                    ("digest", s(hex(&dc.digest))),
                ])
            })
            .collect(),
    );
    let (resolves, disposition) = resolution(proposal);
    let proportional = proportional_post(book, proposal)?;
    let lot_disposal = lot_disposal(proposal, &book.context().units, |vid| {
        accounts.get(&vid).map(|account| account.code.clone())
    })?;
    let (supersedes, supersedes_lines) = supersession(proposal)?;
    let bound = out.is_bound();
    let authority_posture = out.authority_posture();
    let bound_void = !out.can_confirm() && disposition == Some("voids");
    // An Agent's trunk plan is a rehearsal (plan §15.3): it binds the
    // Agent's capability, which commit_plan refuses (FA-REF-013), so no
    // commit is suggested; a Human principal posts the intent.
    let rehearsal = out.is_bound_agent();
    let command = if !out.can_confirm() {
        "fa_post_commit_plan".to_string()
    } else if bound {
        operator_command(
            args,
            &format!(
                "commit --plan {}",
                quoted_argument(args.flag("--plan-out").unwrap_or("-"))
            ),
        )
    } else {
        let quoted = |word: &str| format!("'{}'", word.replace('\'', "'\\''"));
        let mut command = format!(
            "fa commit --plan {}",
            quoted(args.flag("--plan-out").unwrap_or("-"))
        );
        for flag in ["--book", "--keys", "--as"] {
            if let Some(value) = args.flag(flag) {
                command.push_str(&format!(" {flag} {}", quoted(value)));
            }
        }
        // The verb's implied operations (a disposal's or allocation's read,
        // a year-end close's read and close) and every --grant: a restored
        // plan never grants them, so the commit caller supplies the same
        // capability through these ordinary command arguments.
        command.push_str(&commit_grants(capability));
        command.push_str(" --json");
        command
    };
    let commit_guidance = if rehearsal {
        if rule_derived {
            "This Agent-profile plan is a rehearsal: it commits for no one (FA-REF-013). A Human holding read and post must independently prepare the same rule derivation with --dry-run, review the new single-entry plan, and commit it under that same capability."
        } else {
            "This Agent-profile plan is a rehearsal: it commits for no one (FA-REF-013). Plan the same intent into a draft with --draft <name> (open one with `fa draft new <name>`); a Human holding approve promotes the draft."
        }.to_string()
    } else if bound_void {
        "MCP cannot commit this void plan. Ask the operator to separately prepare, review and confirm the release.".to_string()
    } else {
        command.clone()
    };
    let next_actions = if bound_void || rehearsal {
        Vec::new()
    } else {
        vec![(command, if !out.can_confirm() {
            "review this exact plan, then call fa_post_commit_plan with plan set to data.bytes in the same launch-bound session"
        } else if bound {
            OPERATOR_PLAN_GUIDANCE
        } else {
            "review this exact plan, then commit it with the same caller capability; when --plan is -, forward data.bytes on stdin"
        }.to_string())]
    };
    let mut human = format!(
        "Planned {} effective {} in {} at sequence {}; nothing was written to the book.\nPreparer {:032x}\nProposal {}\nNative effects {}\nCertificate {}\n{}\nScope: same-snapshot-post; any intervening publication requires another dry run. Authority: {authority_posture}.\n{commit_guidance}",
        proposal.class.name().unwrap_or("?"),
        proposal.effective_date.render(),
        certificate.period,
        certificate.snapshot_seq.0,
        certificate.principal.0,
        hex(&certificate.proposal_digest),
        hex(&certificate.effects_digest),
        certificate_digest,
        human_legs.join("\n"),
    );
    if let Some((_, line)) = &derivation {
        human.push('\n');
        human.push_str(line);
    }
    if let Some(date) = reverse_on {
        human.push_str(&format!("\nScheduled exact reversal on {}", date.render()));
    }
    if let Some(deadline) = deadline.as_str() {
        human.push_str(&format!(
            "\nHeld until {deadline} if this plan is committed (fa commit --plan, with --no-tick on a host that records no clock): the deadline counts from the book's latest clock record when the plan was made, and may already have passed when it is committed. Posted without --dry-run on a host that records no clock, the deadline counts from a clock record made for that posting; through a daemon with timed work, from its latest record."
        ));
    }
    if let Some((ordinal, requested, moved)) = &balancing {
        human.push_str(&format!(
            "\nBalancing leg {ordinal}: requested {requested}, planned {moved}"
        ));
    }
    if let Some(disposition) = disposition {
        human.push_str(&format!("\nResolution disposition: {disposition}"));
    }
    for (_, line) in proportional.iter().chain(&lot_disposal) {
        human.push('\n');
        human.push_str(line);
    }
    if !application_lines.is_empty() {
        human.push('\n');
        human.push_str(&application_lines.join("\n"));
    }
    if !fx_difference_lines.is_empty() {
        human.push('\n');
        human.push_str(&fx_difference_lines.join("\n"));
    }
    if let Some((_, lines)) = &net_effect {
        human.push_str("\nNet effect (the target plus this entry):\n");
        human.push_str(&lines.join("\n"));
    }
    if let Some(target) = resolves {
        human.push_str(&format!("\nResolves hold {:032x}", target.0));
    }
    for line in &supersedes_lines {
        human.push('\n');
        human.push_str(line);
    }
    let encoded = hex(&bytes);
    if args.flag("--plan-out").is_none() {
        human.push_str(&format!(
            "\nComplete canonical plan bytes (hex):\n{encoded}"
        ));
    }
    // Complete rendering and encoding before creating a file, and create
    // the entire optional file before publishing any successful plan event.
    if let Some(path) = args.flag("--plan-out") {
        write_post_plan(files, path, &bytes)?;
    }
    for warning in &warned.warnings {
        out.warn(format!("{}: {}", warning.kind.name(), warning.message));
    }
    for (kind, reason) in &warned.unchecked {
        out.warn(format!("{} not checked: {reason}", kind.name()));
    }
    if bound_void || rehearsal {
        out.warn(&commit_guidance);
    }
    out.known_at(certificate.snapshot_seq);
    out.effective(format!("period:{}", certificate.period));
    out.event_with_actions(
        "plan",
        vec![
            (
                "intent_kind",
                s(if rule_derived {
                    "RuleDerived"
                } else {
                    "PostEntry"
                }),
            ),
            ("class", s(proposal.class.name().unwrap_or("?"))),
            (
                "derivation",
                derivation.map_or(Json::Null, |(json, _)| json),
            ),
            ("effective_date", s(proposal.effective_date.render())),
            (
                "reverse_on",
                reverse_on.map_or(Json::Null, |date| s(date.render())),
            ),
            ("deadline", deadline),
            ("deadline_utc_ns", deadline_utc_ns),
            ("period", s(&certificate.period)),
            ("principal", s(format!("{:032x}", certificate.principal.0))),
            ("idempotency_key", s(hex(&proposal.idempotency_key))),
            ("intent_digest", s(hex(&certificate.intent_digest))),
            ("proposal_digest", s(hex(&certificate.proposal_digest))),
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
            ("legs", Json::Arr(legs)),
            (
                "requested",
                balancing
                    .as_ref()
                    .map_or(Json::Null, |(_, requested, _)| s(requested)),
            ),
            (
                "moved",
                balancing
                    .as_ref()
                    .map_or(Json::Null, |(_, _, moved)| s(moved)),
            ),
            ("valuation", valuation),
            ("application", application),
            ("fx_differences", fx_differences),
            (
                "resolves",
                resolves.map_or(Json::Null, |entry| s(format!("{:032x}", entry.0))),
            ),
            ("disposition", disposition.map_or(Json::Null, s)),
            (
                "proportional_post",
                proportional.map_or(Json::Null, |(json, _)| json),
            ),
            (
                "lot_disposal",
                lot_disposal.map_or(Json::Null, |(json, _)| json),
            ),
            ("supersedes", supersedes),
            ("evidence", evidence_heads(proposal)),
            (
                "net_effect",
                net_effect.map_or(Json::Null, |(json, _)| json),
            ),
            ("approvals", Json::Int(plan.approvals().len() as i128)),
            ("warnings", warnings),
            ("unchecked", unchecked),
            ("decision_cards", decision_cards),
            ("bytes", s(encoded)),
            ("file", args.flag("--plan-out").map_or(Json::Null, s)),
            ("scope", s("same-snapshot-post")),
            ("authority", s(authority_posture)),
        ],
        &human,
        &next_actions,
    );
    Ok(())
}

pub(super) fn emit_replacement_plan(
    out: &Out,
    book: &Book,
    files: &Files,
    args: &Args,
    plan: &ReplacementPlan,
    capability: &Capability,
) -> Result<(), Fail> {
    let encode = |e| Fail::Internal(format!("encode admitted correction plan: {e}"));
    let bytes = plan.canonical_bytes().map_err(encode)?;
    let digest = hex(&plan.digest().map_err(encode)?);
    let certificate_digest = hex(&plan.certificate_digest().map_err(encode)?);
    let certificate = plan.replacement().certificate();
    let target = plan.reversal().proposal().supersession[0].target;
    let embedded_reader;
    let reader = if out.is_bound() {
        capability
    } else {
        embedded_reader = Capability::embedded(capability.holder(), &["read"])
            .map_err(|e| Fail::Internal(format!("the embedded read capability: {e}")))?;
        &embedded_reader
    };
    let accounts: std::collections::BTreeMap<_, _> = match book.accounts(reader)? {
        Ok(rows) => rows.into_iter().map(|a| (a.vid, a)).collect(),
        Err(_) if capability.holds(fa_policy::Op::Post) => std::collections::BTreeMap::new(),
        Err(refusal) => return Err(refusal.into()),
    };
    let reasons = ReasonCodes::embedded().map_err(|e| Fail::Internal(e.to_string()))?;
    let mut human = format!(
        "Planned atomic correction of {:032x} at sequence {}; nothing was written.\nCertificate {certificate_digest}",
        target.vid.0, certificate.snapshot_seq.0
    );
    let mut members = Vec::new();
    for member in [plan.reversal(), plan.replacement()] {
        let proposal = member.proposal();
        let mut legs = Vec::new();
        human.push_str(&format!(
            "\n{} effective {} in {}:",
            proposal.class.name().unwrap_or("?"),
            proposal.effective_date,
            member.certificate().period
        ));
        for (ordinal, leg) in proposal.legs.iter().enumerate() {
            let code = accounts.get(&leg.account_ref).map(|a| a.code.as_str());
            legs.push(batch_plan::member_leg(
                book,
                (ordinal, leg),
                code,
                &mut human,
            )?);
        }
        members.push(obj(vec![
            ("class", s(proposal.class.name().unwrap_or("?"))),
            ("effective_date", s(proposal.effective_date.render())),
            ("period", s(&member.certificate().period)),
            ("idempotency_key", s(hex(&proposal.idempotency_key))),
            ("intent_digest", s(hex(&member.certificate().intent_digest))),
            (
                "proposal_digest",
                s(hex(&member.certificate().proposal_digest)),
            ),
            (
                "entry_digest",
                s(hex(&member.prepared_entry().entry_digest)),
            ),
            ("legs", Json::Arr(legs)),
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
            ("evidence", evidence_heads(proposal)),
            ("approvals", Json::Int(member.approvals().len() as i128)),
        ]));
    }
    let encoded = hex(&bytes);
    let rehearsal = out.is_bound_agent();
    let command = if !out.can_confirm() {
        "fa_post_commit_plan".to_string()
    } else if out.is_bound() {
        operator_command(
            args,
            &format!(
                "commit --plan {}",
                quoted_argument(args.flag("--plan-out").unwrap_or("-"))
            ),
        )
    } else {
        let quoted = |word: &str| format!("'{}'", word.replace('\'', "'\\''"));
        let mut command = format!(
            "fa commit --plan {}",
            quoted(args.flag("--plan-out").unwrap_or("-"))
        );
        for flag in ["--book", "--keys", "--as"] {
            if let Some(value) = args.flag(flag) {
                command.push_str(&format!(" {flag} {}", quoted(value)));
            }
        }
        command.push_str(&commit_grants(capability));
        command.push_str(" --json");
        command
    };
    let actions = if rehearsal {
        let warning = "This Agent-profile correction plan is a rehearsal and cannot commit to trunk (FA-REF-013). To retain both reviewed entries, repeat the correction with --draft <empty draft> for independent promotion.";
        out.warn(warning);
        human.push_str(&format!("\n{warning}"));
        Vec::new()
    } else {
        human.push_str(&format!("\nReview both entries, then {command}"));
        vec![(command, if out.is_bound() && out.can_confirm() {
            OPERATOR_PLAN_GUIDANCE
        } else {
            "commit the complete artifact with the same independently supplied capability; forward data.bytes when the input is stdin"
        }.into())]
    };
    if args.flag("--plan-out").is_none() {
        human.push_str(&format!(
            "\nComplete canonical plan bytes (hex):\n{encoded}"
        ));
    }
    if let Some(path) = args.flag("--plan-out") {
        write_post_plan(files, path, &bytes)?;
    }
    out.at_book(book)?;
    out.known_at(certificate.snapshot_seq);
    out.event_with_actions(
        "replacement_plan",
        vec![
            ("intent_kind", s("Replace")),
            ("target", s(format!("{:032x}", target.vid.0))),
            ("principal", s(format!("{:032x}", certificate.principal.0))),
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
            ("plan_digest", s(digest)),
            ("members", Json::Arr(members)),
            ("bytes", s(encoded)),
            ("file", args.flag("--plan-out").map_or(Json::Null, s)),
            ("scope", s("same-snapshot-replacement")),
            ("authority", s(out.authority_posture())),
        ],
        &human,
        &actions,
    );
    Ok(())
}

fn commit_replacement_cmd(
    ctx: &mut Ctx<'_>,
    args: &Args,
    plan: ReplacementPlan,
) -> Result<(), Fail> {
    let encode = |e| {
        usage(
            format!("correction plan: {e}"),
            "pass the unchanged artifact from a successful correction dry-run",
        )
    };
    let plan_digest = hex(&plan.digest().map_err(encode)?);
    let certificate_digest = hex(&plan.certificate_digest().map_err(encode)?);
    verify_confirm_plan(args, &certificate_digest, "replacement plan")?;
    let capability = ctx.capability(args, &["post"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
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
    let (reversal, replacement) = match book.commit_replacement_plan(plan.clone(), &capability)? {
        Ok(pair) => pair,
        Err(refusal) if refusal.code == fa_journal::refusal::code::PLAN_INVALIDATED => {
            let replanned = match book.replan_replacement(&plan, &capability)? {
                Ok(replanned) => Ok(fresh_replacement(replanned)?),
                Err(replan) => Err(replan),
            };
            return Err(stale_plan(refusal, replanned, &ctx.out, args));
        }
        Err(refusal) => return Err(refusal.into()),
    };
    let already = matches!(replacement, Posted::AlreadyRecorded { .. });
    ctx.out
        .at_write(&book, replacement.recorded_at(), already)?;
    super::document_claim::note_repeat(&ctx.out, &book, &capability, &replacement)?;
    ctx.out.event("replacement_plan_committed", vec![
        ("reversal", s(format!("{:032x}", reversal.entry_ref().vid.0))),
        ("reversal_digest", s(hex(&reversal.entry_ref().entry_digest))),
        ("replacement", s(format!("{:032x}", replacement.entry_ref().vid.0))),
        ("replacement_digest", s(hex(&replacement.entry_ref().entry_digest))),
        ("recorded_at", Json::Int(i128::from(replacement.recorded_at().0))),
        ("reversal_period", reversal.period().map_or(Json::Null, s)),
        ("replacement_period", replacement.period().map_or(Json::Null, s)),
        ("already_recorded", Json::Bool(already)),
        ("plan_digest", s(&plan_digest)), ("certificate_digest", s(&certificate_digest)),
    ], &format!("{} correction plan {plan_digest}: reversal {:032x} and replacement {:032x} at sequence {}", if already { "Already committed" } else { "Committed" }, reversal.entry_ref().vid.0, replacement.entry_ref().vid.0, replacement.recorded_at().0));
    Ok(())
}

pub(super) fn commit_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 1 || args.flag_all("--plan").len() != 1 {
        return Err(usage(
            "commit requires exactly one --plan and no positional arguments",
            if !ctx.out.can_confirm() {
                "call fa_post_commit_plan with exactly one of plan or plan_file; this session's authority stays fixed"
            } else if ctx.out.is_bound() {
                "fa --token '<same-token-file>' commit --plan <file|-> --json; replace <same-token-file> with the original token file and keep the same book"
            } else {
                "fa commit --plan <file|-> [--as <principal>] [--grant <op>]... --json"
            },
        ));
    }
    let path = args.require("--plan", "the exact reviewed plan file, or - for stdin")?;
    let _ = confirm_plan_digest(args)?;
    let preflight_cap = ctx.capability(args, &["post"])?;
    fa_policy::require(&preflight_cap, fa_policy::Op::Post, "committing a plan")
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    if preflight_cap.profile() == fa_policy::Profile::Agent {
        return Err(Fail::Refusal(fa_journal::policy::refusal(
            &fa_policy::Denial::AgentOnTrunk,
        )));
    }
    ctx.books.admit_current_before_input(args, &preflight_cap)?;
    let plan = match read_post_plan(&ctx.files, path)? {
        CommitPlan::Post(plan) => *plan,
        CommitPlan::Replacement(plan) => return commit_replacement_cmd(ctx, args, *plan),
        CommitPlan::Batch(plan) => return batch_plan::commit(ctx, args, *plan),
    };
    let plan_digest = hex(&plan.digest().map_err(|e| {
        usage(
            format!("cannot identify plan: {e}"),
            "pass the unchanged plan from --dry-run",
        )
    })?);
    let certificate_digest = hex(&plan.certificate().digest().map_err(|e| {
        usage(
            format!("cannot identify plan certificate: {e}"),
            "pass the unchanged plan from --dry-run",
        )
    })?);
    // The artifact is never confirmation for a bound MCP host's dangerous
    // release, even when its capability exactly matches an owner's plan.
    // This check runs before the book is opened and before retry lookup.
    let voids = matches!(
        plan.proposal()
            .pending
            .as_ref()
            .and_then(|pending| pending.disposition.as_ref()),
        Some(Disposition::Voids)
    ) || matches!(
        plan.proposal().control.as_ref(),
        Some(ControlPayload::ReservationRelease)
    );
    if !ctx.out.can_confirm() && voids {
        gate(&ctx.out, args, "resolve", None, &Condition::Voids)?;
    }
    if plan.proposal().class == EntryClass::CLOSING {
        gate(
            &ctx.out,
            args,
            "close",
            Some("year-end"),
            &Condition::Always,
        )?;
    }
    verify_confirm_plan(args, &certificate_digest, "post plan")?;
    let capability = ctx.capability(args, &["post"])?;
    // Checks the clock record a timed hold counts from (fa-o9b7).
    let clock = ctx.capability(args, &["post", "read"])?;
    let time_recorded = ctx.time_already_recorded();
    let mut book = ctx.books.open_admitted(args, |book| {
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
    saved_plan_clock(
        &mut book,
        &ctx.out,
        args,
        time_recorded,
        &clock,
        &[plan.proposal()],
    )?;
    super::posting::warn_of_similar_planned(&ctx.out, &book, &[plan.proposal()], &clock, &[])?;
    let posted = match book.commit_plan(plan.clone(), &capability)? {
        Ok(posted) => posted,
        Err(refusal) if refusal.code == fa_journal::refusal::code::PLAN_INVALIDATED => {
            let replanned = match book.replan(&plan, &capability)? {
                Ok(replanned) => {
                    let planned = [replanned.plan.proposal()];
                    match super::posting::similar_to_replanned(&ctx.out, &book, &planned, &clock)? {
                        Some(similar) => Err(similar),
                        None => Ok(fresh_post(replanned)?),
                    }
                }
                Err(replan) => Err(replan),
            };
            return Err(stale_plan(refusal, replanned, &ctx.out, args));
        }
        Err(refusal) => return Err(refusal.into()),
    };
    super::document_claim::note_repeat(&ctx.out, &book, &capability, &posted)?;
    let (entry_ref, recorded_at, period, already_recorded) = match posted {
        Posted::Committed {
            entry_ref,
            recorded_at,
            period,
        } => (entry_ref, recorded_at, Some(period), false),
        Posted::AlreadyRecorded {
            entry_ref,
            recorded_at,
        } => (entry_ref, recorded_at, None, true),
    };
    ctx.out.at_write(&book, recorded_at, already_recorded)?;
    if let Some(ref period) = period {
        ctx.out.effective(format!("period:{period}"));
    }
    ctx.out.event(
        "plan_committed",
        vec![
            ("vid", s(format!("{:032x}", entry_ref.vid.0))),
            ("entry_digest", s(hex(&entry_ref.entry_digest))),
            ("recorded_at", Json::Int(i128::from(recorded_at.0))),
            ("period", period.as_ref().map_or(Json::Null, s)),
            ("already_recorded", Json::Bool(already_recorded)),
            ("plan_digest", s(&plan_digest)),
            ("certificate_digest", s(&certificate_digest)),
        ],
        &format!(
            "{} plan {plan_digest} as entry {:032x}, recorded at {} (certificate {certificate_digest})",
            if already_recorded {
                "Already committed"
            } else {
                "Committed"
            },
            entry_ref.vid.0,
            recorded_at.0,
        ),
    );
    Ok(())
}

/// A fresh plan in a stale plan's refusal detail (fa-we7).
pub(super) struct FreshPlan {
    plan_digest: [u8; 32],
    certificate_digest: [u8; 32],
    snapshot_seq: CommitSeq,
    security_policy_epoch: u64,
    /// A PostEntry plan's period; null for a correction or a batch.
    period: Option<String>,
    /// For a correction, its replacement member's, as its dry run shows.
    effects_digest: [u8; 32],
    bytes: Vec<u8>,
}

fn fresh_error(error: fa::IntentError) -> Fail {
    Fail::Internal(format!("fresh plan: {error}"))
}

fn fresh_post(replanned: fa::Replanned) -> Result<(Vec<&'static str>, FreshPlan), Fail> {
    let plan = &replanned.plan;
    let certificate = plan.certificate();
    Ok((
        replanned.changed,
        FreshPlan {
            plan_digest: plan.digest().map_err(fresh_error)?,
            certificate_digest: certificate.digest().map_err(fresh_error)?,
            snapshot_seq: certificate.snapshot_seq,
            security_policy_epoch: certificate.security_policy_epoch,
            period: Some(certificate.period.clone()),
            effects_digest: certificate.effects_digest,
            bytes: plan.canonical_bytes().map_err(fresh_error)?,
        },
    ))
}

fn fresh_replacement(
    replanned: fa::Replanned<ReplacementPlan>,
) -> Result<(Vec<&'static str>, FreshPlan), Fail> {
    let plan = &replanned.plan;
    let certificate = plan.replacement().certificate();
    Ok((
        replanned.changed,
        FreshPlan {
            plan_digest: plan.digest().map_err(fresh_error)?,
            certificate_digest: plan.certificate_digest().map_err(fresh_error)?,
            snapshot_seq: certificate.snapshot_seq,
            security_policy_epoch: certificate.security_policy_epoch,
            period: None,
            effects_digest: certificate.effects_digest,
            bytes: plan.canonical_bytes().map_err(fresh_error)?,
        },
    ))
}

pub(super) fn fresh_batch(
    replanned: fa::Replanned<fa::BatchPlan>,
) -> Result<(Vec<&'static str>, FreshPlan), Fail> {
    let plan = &replanned.plan;
    let certificate = plan.certificate();
    Ok((
        replanned.changed,
        FreshPlan {
            plan_digest: plan.digest().map_err(fresh_error)?,
            certificate_digest: plan.certificate_digest().map_err(fresh_error)?,
            snapshot_seq: certificate.snapshot_seq,
            security_policy_epoch: certificate.security_policy_epoch,
            period: None,
            effects_digest: certificate.effects_digest,
            bytes: plan.canonical_bytes().map_err(fresh_error)?,
        },
    ))
}

/// A stale plan's PlanInvalidated (plan §10.4, fa-we7): the refusal names
/// what changed and carries a fresh plan of the same intent at the current
/// head in its `detail`, never committed here. When the intent can no
/// longer be planned (the period closed, its key recorded meanwhile), or an
/// Agent has to say first why its entry is separate from a recorded one
/// ([`super::posting::similar_to_replanned`]), the detail carries that
/// refusal instead.
pub(super) fn stale_plan(
    mut refusal: Refusal,
    replanned: Result<(Vec<&'static str>, FreshPlan), Refusal>,
    out: &Out,
    args: &Args,
) -> Fail {
    let detail = match replanned {
        Ok((changed, fresh)) => {
            refusal.fix = if !out.can_confirm() {
                "review detail.fresh_plan (detail.changed names what differs from the refused plan); to commit it unchanged, call fa_post_commit_plan with plan set to detail.fresh_plan.bytes"
                    .to_string()
            } else if out.is_bound() {
                format!(
                    "review detail.fresh_plan (detail.changed names what differs from the refused plan); pass detail.fresh_plan.bytes on stdin to {}; replace <same-token-file> with the original token file and reuse the same holder capability",
                    operator_command(args, "commit --plan -")
                )
            } else {
                "review detail.fresh_plan (detail.changed names what differs from the refused plan); to commit it unchanged, pass its bytes: fa commit --plan - (the hex on stdin)"
                    .to_string()
            };
            obj(vec![
                ("changed", Json::Arr(changed.into_iter().map(s).collect())),
                (
                    "fresh_plan",
                    obj(vec![
                        ("plan_digest", s(hex(&fresh.plan_digest))),
                        ("certificate_digest", s(hex(&fresh.certificate_digest))),
                        ("snapshot_seq", Json::Int(i128::from(fresh.snapshot_seq.0))),
                        (
                            "security_policy_epoch",
                            Json::Int(i128::from(fresh.security_policy_epoch)),
                        ),
                        ("period", fresh.period.map_or(Json::Null, s)),
                        ("effects_digest", s(hex(&fresh.effects_digest))),
                        ("bytes", s(hex(&fresh.bytes))),
                    ]),
                ),
                ("replan_refusal", Json::Null),
            ])
        }
        Err(replan) => obj(vec![
            ("changed", Json::Null),
            ("fresh_plan", Json::Null),
            (
                "replan_refusal",
                obj(vec![
                    ("refusal_id", s(replan.code)),
                    ("exit", Json::Int(i128::from(replan.exit))),
                    ("message", s(&replan.message)),
                    ("fix", s(&replan.fix)),
                ]),
            ),
        ]),
    };
    Fail::RefusalDetail(Box::new((refusal, detail)))
}

/// The `timeout_ns` of a timed hold (a Pending that releases itself).
pub(crate) fn timeout_of(proposal: &EntryPayload) -> Option<u64> {
    proposal
        .pending
        .as_ref()
        .and_then(|pending| pending.timeout_ns)
}

/// A timed hold's deadline (plan §5.4, fa-o9b7) as `(deadline,
/// deadline_utc_ns)`: the instant of the clock record a hold committed at
/// `seq` counts from, plus its timeout. Both are null without a timeout,
/// before the book's first clock record, and when `reader` may not read the
/// book's clock: showing the deadline never fails a posting.
pub(crate) fn hold_deadline(
    book: &Book,
    reader: &Capability,
    timeout: Option<u64>,
    seq: CommitSeq,
) -> Result<(Json, Json), Fail> {
    let Some(timeout) = timeout else {
        return Ok((Json::Null, Json::Null));
    };
    let Ok(Some(anchor)) = book.hold_anchor(reader, seq)? else {
        return Ok((Json::Null, Json::Null));
    };
    Ok(match anchor.observed_utc_ns.checked_add(timeout) {
        Some(deadline) => (
            s(fa_time::UtcInstant::from_unix_ns(deadline).to_string()),
            Json::Int(i128::from(deadline)),
        ),
        None => (Json::Null, Json::Null),
    })
}

/// The capability that reads what a result shows beside its effect (chart
/// names, a hold's deadline). A launch-bound session's own token decides
/// whether it may; the embedded posture's operator reads as the acting
/// principal without widening the capability that wrote.
pub(crate) fn display_reader(out: &Out, capability: &Capability) -> Result<Capability, Fail> {
    if out.is_bound() {
        Ok(capability.clone())
    } else {
        Capability::embedded(capability.holder(), &["read"])
            .map_err(|e| Fail::Internal(format!("the embedded read capability: {e}")))
    }
}

/// What `fa post` and `fa reserve` show about a timed hold (fa-o9b7): when
/// it releases itself, and the clock record this command journaled first.
pub(crate) struct HoldTiming {
    deadline: Json,
    deadline_utc_ns: Json,
    clock_entry: Json,
}

impl HoldTiming {
    /// An entry that is not a timed hold, or a command that recorded no clock.
    pub(crate) fn none() -> Self {
        Self {
            deadline: Json::Null,
            deadline_utc_ns: Json::Null,
            clock_entry: Json::Null,
        }
    }

    pub(crate) fn of(
        book: &Book,
        reader: &Capability,
        timeout: Option<u64>,
        posted: &Posted,
        clock: Option<&fa_journal::Ticked>,
    ) -> Result<Self, Fail> {
        let (deadline, deadline_utc_ns) =
            hold_deadline(book, reader, timeout, posted.recorded_at())?;
        Ok(Self {
            deadline,
            deadline_utc_ns,
            clock_entry: clock.map_or(Json::Null, |ticked| {
                s(format!("{:032x}", ticked.tick.entry.0))
            }),
        })
    }
}

/// fa-o9b7: a saved plan's timed hold counts from the clock record of the
/// book it was planned on. A fresh record at commit would invalidate the plan
/// (it witnesses the latest record), so on a host that records no clock the
/// plan commits only under `--no-tick`, which keeps the deadline it shows; an
/// exact retry, which writes nothing, needs neither. The record the hold
/// counts from is then checked like that of any timed hold this command
/// records no clock for: refused in a clock gap or when it is not
/// corroborated, and named in a warning where no daemon keeps the clock.
pub(super) fn saved_plan_clock(
    book: &mut Book,
    out: &Out,
    args: &Args,
    time_recorded: bool,
    clock: &Capability,
    proposals: &[&EntryPayload],
) -> Result<(), Fail> {
    let timed: Vec<&EntryPayload> = proposals
        .iter()
        .copied()
        .filter(|proposal| timeout_of(proposal).is_some())
        .collect();
    if timed.is_empty() || super::posting::already_posted(book, clock, &timed)? {
        return Ok(());
    }
    if !time_recorded && !args.switch("--no-tick") {
        return Err(usage(
            "this plan holds amounts until a deadline that counts from the clock record of the book it was planned on, which may be weeks old; nothing was posted",
            "commit it with --no-tick to keep the deadline the plan shows, or post the intent with fa reserve or fa post (no --dry-run), which records this host's clock first",
        ));
    }
    super::posting::check_unrecorded_holds(
        book,
        out,
        time_recorded,
        clock,
        super::posting::ANCHOR_FIX_PLAN,
    )
}

pub(crate) fn emit_posted(
    out: &Out,
    posted: Posted,
    class_name: &str,
    typed_reversal: bool,
    reversal_detail: Option<(String, Reason)>,
    amounts: Option<(String, String)>,
) -> Result<(), Fail> {
    emit_posted_timed(
        out,
        posted,
        class_name,
        typed_reversal,
        reversal_detail,
        amounts,
        HoldTiming::none(),
    )
}

pub(crate) fn emit_posted_timed(
    out: &Out,
    posted: Posted,
    class_name: &str,
    typed_reversal: bool,
    reversal_detail: Option<(String, Reason)>,
    amounts: Option<(String, String)>,
    timing: HoldTiming,
) -> Result<(), Fail> {
    let (requested, moved) = match &amounts {
        Some((r, m)) => (s(r), s(m)),
        None => (Json::Null, Json::Null),
    };
    let balancing_text = amounts.as_ref().map_or(String::new(), |(r, m)| {
        format!(" · balancing: requested {r}, moved {m}")
    });
    match posted {
        Posted::Committed {
            entry_ref,
            recorded_at,
            period,
        } => {
            if typed_reversal {
                let (target, reason) = reversal_detail.ok_or_else(|| {
                    Fail::Internal("an admitted typed reversal has no supersession".into())
                })?;
                out.event(
                    "reversed",
                    vec![
                        ("vid", s(format!("{:032x}", entry_ref.vid.0))),
                        ("entry_digest", s(hex(&entry_ref.entry_digest))),
                        ("recorded_at", Json::Int(i128::from(recorded_at.0))),
                        ("period", s(&period)),
                        ("target", s(&target)),
                        ("reason_code", Json::Int(i128::from(reason.code))),
                        ("reason", s(&reason.name)),
                    ],
                    &format!(
                        "reversed {target} as {:032x} in {period}, recorded at {} · reason {}",
                        entry_ref.vid.0, recorded_at.0, reason.name
                    ),
                );
                return Ok(());
            }
            let mut timing_text = String::new();
            if let Some(deadline) = timing.deadline.as_str() {
                timing_text.push_str(&format!(" · held until {deadline}"));
            }
            if let Some(clock) = timing.clock_entry.as_str() {
                timing_text.push_str(&format!(
                    ", counted from this host's clock, recorded first as {clock}"
                ));
            }
            out.event(
                "posted",
                vec![
                    ("class", s(class_name)),
                    ("vid", s(format!("{:032x}", entry_ref.vid.0))),
                    ("entry_digest", s(hex(&entry_ref.entry_digest))),
                    ("recorded_at", Json::Int(i128::from(recorded_at.0))),
                    ("period", s(&period)),
                    ("requested", requested),
                    ("moved", moved),
                    ("deadline", timing.deadline),
                    ("deadline_utc_ns", timing.deadline_utc_ns),
                    ("clock_entry", timing.clock_entry),
                ],
                &format!(
                    "posted {:032x} in {period}, recorded at {} (entry_digest {}){balancing_text}{timing_text}",
                    entry_ref.vid.0,
                    recorded_at.0,
                    hex(&entry_ref.entry_digest)
                ),
            );
        }
        Posted::AlreadyRecorded {
            entry_ref,
            recorded_at,
        } => {
            out.event(
                "recorded",
                vec![
                    ("vid", s(format!("{:032x}", entry_ref.vid.0))),
                    ("entry_digest", s(hex(&entry_ref.entry_digest))),
                    ("recorded_at", Json::Int(i128::from(recorded_at.0))),
                    ("requested", requested),
                    ("moved", moved),
                ],
                &format!(
                    "already recorded as {:032x} at {} (same idempotency_key); nothing new was written{balancing_text}",
                    entry_ref.vid.0, recorded_at.0
                ),
            );
        }
    }
    Ok(())
}

const MAX_REVIEW_BYTES: usize = {
    let a = if MAX_ALLOCATION_REVIEW_BYTES > MAX_BALANCE_ALLOCATION_REVIEW_BYTES {
        MAX_ALLOCATION_REVIEW_BYTES
    } else {
        MAX_BALANCE_ALLOCATION_REVIEW_BYTES
    };
    let b = if MAX_SETTLEMENT_REVIEW_BYTES > MAX_SETTLEMENT_GROUP_REVIEW_BYTES {
        MAX_SETTLEMENT_REVIEW_BYTES
    } else {
        MAX_SETTLEMENT_GROUP_REVIEW_BYTES
    };
    let existing = if a > b { a } else { b };
    if existing > MAX_REPLACEMENT_REVIEW_BYTES {
        existing
    } else {
        MAX_REPLACEMENT_REVIEW_BYTES
    }
};

pub(crate) fn decode_hex_bytes(text: &str, what: &str) -> Result<Vec<u8>, Fail> {
    let trimmed = text.trim();
    if trimmed.is_empty()
        || !trimmed.len().is_multiple_of(2)
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(usage(
            format!("expected a canonical binary {what} or its complete hex encoding"),
            format!("pass --review <file> or the {what} event's complete bytes hex string"),
        ));
    }
    if trimmed.len() / 2 > MAX_REVIEW_BYTES {
        return Err(usage(
            format!("{what} exceeds its canonical format limit"),
            format!("pass the complete {what} bytes from a successful review"),
        ));
    }
    trimmed
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digits = std::str::from_utf8(pair).map_err(|_| {
                usage(
                    "invalid review hex",
                    "pass the complete review bytes string",
                )
            })?;
            u8::from_str_radix(digits, 16).map_err(|_| {
                usage(
                    "invalid review hex",
                    "pass the complete review bytes string",
                )
            })
        })
        .collect()
}

/// An approval-free retained review a typed command restores unchanged: a
/// PostEntry intent, or a schema-control proposal (lot policy, asset
/// schedule), which keeps its own Control-origin codec.
pub(crate) trait RetainedReview: Sized {
    fn decode_review(bytes: &[u8]) -> Result<Self, fa::IntentError>;
    fn review_bytes(&self) -> Result<Vec<u8>, fa::IntentError>;
    fn review_digest(&self) -> Result<[u8; 32], fa::IntentError>;
    fn reviewed(&self) -> &fa_model::EntryPayload;
    fn approval_free(&self) -> bool;
}

impl RetainedReview for fa::PostIntent {
    fn decode_review(bytes: &[u8]) -> Result<Self, fa::IntentError> {
        let review = Self::decode(bytes)?;
        if !matches!(&review.proposal().origin, EntryOrigin::Intent { .. }) {
            return Err(fa::IntentError::Invalid(
                "a PostEntry review requires an Intent-origin request; use a single native rule plan",
            ));
        }
        Ok(review)
    }
    fn review_bytes(&self) -> Result<Vec<u8>, fa::IntentError> {
        self.canonical_bytes()
    }
    fn review_digest(&self) -> Result<[u8; 32], fa::IntentError> {
        self.digest()
    }
    fn reviewed(&self) -> &fa_model::EntryPayload {
        self.proposal()
    }
    fn approval_free(&self) -> bool {
        self.approvals().is_empty()
    }
}

impl RetainedReview for fa::SchemaControlReview {
    fn decode_review(bytes: &[u8]) -> Result<Self, fa::IntentError> {
        Self::decode(bytes)
    }
    fn review_bytes(&self) -> Result<Vec<u8>, fa::IntentError> {
        self.canonical_bytes()
    }
    fn review_digest(&self) -> Result<[u8; 32], fa::IntentError> {
        self.digest()
    }
    fn reviewed(&self) -> &fa_model::EntryPayload {
        self.proposal()
    }
    fn approval_free(&self) -> bool {
        // The codec never carries approvals; they are cited on restore.
        true
    }
}

/// Whether a `--review` value is the review's bytes in hex rather than a
/// path: the one rule for the reader and for the host-path checks, so a value
/// the reader opens as a file is never let through them as inline bytes.
pub(crate) fn inline_review_hex(value: &str) -> bool {
    value.len() >= 28
        && value.len().is_multiple_of(2)
        && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn read_review_bytes(files: &Files, path: &str, bound: bool) -> Result<Vec<u8>, Fail> {
    if inline_review_hex(path) {
        return decode_hex_bytes(path, "review");
    }
    if bound && path != "-" {
        return Err(usage(
            "--review cannot name a host filesystem path in a launch-bound request",
            "pass the review event's complete bytes hex string in review, or forward it on stdin with -",
        ));
    }
    let limit = MAX_REVIEW_BYTES * 2 + 2;
    let read = |reader: &mut dyn Read| -> Result<Vec<u8>, Fail> {
        let mut bytes = Vec::new();
        reader
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| {
                usage(
                    format!("{path}: {e}"),
                    "pass a readable review file, - for stdin, or complete review bytes in hex",
                )
            })?;
        Ok(bytes)
    };
    let bytes = if path == "-" {
        match &files.stdin {
            Stdin::Forwarded(bytes) => {
                if bytes.len() > limit {
                    return Err(usage(
                        "review input exceeds its bounded wire size",
                        "pass the complete review bytes from a successful review",
                    ));
                }
                bytes.clone()
            }
            Stdin::Missing => {
                return Err(usage(
                    "- names review stdin, but no bytes reached the command",
                    "forward the review event's bytes string, or pass its saved review file",
                ));
            }
            Stdin::Process => read(&mut std::io::stdin().lock())?,
        }
    } else {
        let mut file = std::fs::File::open(files.resolve(path)).map_err(|e| {
            usage(
                format!("{path}: {e}"),
                "pass the review file saved with --review-out, or its complete hex bytes",
            )
        })?;
        read(&mut file)?
    };
    if bytes.len() > limit {
        return Err(usage(
            "review input exceeds its bounded wire size",
            "pass the complete review bytes from a successful review",
        ));
    }
    if bytes.starts_with(b"FA-INTENT\0")
        || bytes.starts_with(ReplacementReview::MAGIC)
        || bytes.starts_with(fa::SchemaControlReview::MAGIC)
        || bytes.starts_with(fa::RecurringPlan::MAGIC)
        || bytes.starts_with(b"FA-ALLOC-REVIEW\0")
        || bytes.starts_with(b"FA-BAL-REVIEW\0")
        || bytes.starts_with(b"FA-SETTLEMENT-REVIEW\0")
        || bytes.starts_with(b"FA-SETTLEMENT-GROUP-REVIEW\0")
    {
        if bytes.len() > MAX_REVIEW_BYTES {
            return Err(usage(
                "review exceeds its bounded input size",
                "pass the complete review bytes from a successful review",
            ));
        }
        return Ok(bytes);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        usage(
            "expected a canonical binary review or its complete hex encoding",
            "pass --review <file> or the review event's complete bytes hex string",
        )
    })?;
    decode_hex_bytes(text, "review")
}

pub(crate) fn write_review_file(files: &Files, path: &str, bytes: &[u8]) -> Result<(), Fail> {
    if path.is_empty() || path == "-" {
        return Err(usage(
            "--review-out names a new file; - is not an output file",
            "use --review-only to receive the complete review bytes as hex on stdout without writing a file",
        ));
    }
    write_new_output_file(files, path, bytes, "review", "--review-out")
}

/// Which approvals a prepared change needs before it is recorded.
pub(crate) enum ApprovalNeed<'a> {
    /// Always one or more, of the whole review.
    Required,
    /// Those the policy in force asks for, which the refusal then says.
    IfAsked,
    /// As `IfAsked`, for each member of the review by its own proposal digest
    /// and under its own flag.
    OfEach(&'a [(String, &'static str)]),
    /// None; the command that records the change takes no approval.
    Never,
}

/// How a prepared review becomes a record of the book. Every review names its
/// commands, so nobody has to know them (fa-qcb8).
pub(crate) struct Completion<'a> {
    /// The command that records it, as far as its `--review`.
    pub record: &'a str,
    /// What else that command takes, such as `--yes`; may be empty.
    pub options: &'a str,
    pub approval: ApprovalNeed<'a>,
}

impl Completion<'_> {
    /// The commands that complete the review `digest` and why, the next first.
    pub(crate) fn steps(&self, args: &Args, digest: &str) -> Vec<(String, String)> {
        // Without a file the review is the event's own `bytes` field.
        let review = args
            .flag("--review-out")
            .map_or_else(|| "<bytes>".to_string(), quoted_argument);
        let record = |approval: &str| {
            let mut command = format!("{} --review {review} --digest {digest}", self.record);
            for option in [approval, self.options] {
                if !option.is_empty() {
                    command.push(' ');
                    command.push_str(option);
                }
            }
            command.push_str(&review_author(args));
            // What the preparer was granted, the record needs too; a grant that
            // reaches a Closed period is confirmed besides (`[[dangerous]]`).
            let grants = args.flag_all("--grant");
            for grant in &grants {
                command.push_str(" --grant ");
                command.push_str(&quoted_argument(grant));
            }
            if grants.contains(&"post_closed") && !self.options.contains("--yes") {
                command.push_str(" --yes");
            }
            command.push_str(" --json");
            command
        };
        let approve =
            |what: &str| format!("fa approve {what} --as <approver> --sign-key <key-file> --json");
        let whole = format!("--review {review} --digest {digest}");
        let as_reviewed = "record the change as reviewed; where the policy asks for an approval this is refused and nothing is written";
        match &self.approval {
            ApprovalNeed::Required => vec![
                (
                    approve(&whole),
                    "someone who did not prepare the change reads it and signs it; where two approvals are needed, another person does the same".to_string(),
                ),
                (
                    record("--approval <approval-vid>"),
                    "record the approved change, with one --approval for each approval".to_string(),
                ),
            ],
            ApprovalNeed::IfAsked => vec![
                (record(""), as_reviewed.to_string()),
                (
                    approve(&whole),
                    "only where the policy asks for it: someone who did not prepare the change reads it and signs it, and the first command runs again with one --approval <approval-vid> for each approval".to_string(),
                ),
            ],
            ApprovalNeed::OfEach(members) => {
                let mut steps = vec![(record(""), as_reviewed.to_string())];
                steps.extend(members.iter().map(|(proposal, flag)| {
                    (
                        approve(&format!("--proposal {proposal}")),
                        format!("only where the policy asks for it: someone who did not prepare the change reads it and signs it, and the first command runs again with one {flag} <approval-vid> for each approval"),
                    )
                }));
                steps
            }
            ApprovalNeed::Never => vec![(record(""), "record the change as reviewed".to_string())],
        }
    }
}

/// ` --as <who>` as the reviewed change was prepared: a review names its
/// author, and only they can restore it.
pub(crate) fn review_author(args: &Args) -> String {
    args.flag("--as")
        .map_or_else(String::new, |who| format!(" --as {}", quoted_argument(who)))
}

/// `steps` below the human text of a review, one per line.
pub(crate) fn steps_text(steps: &[(String, String)]) -> String {
    steps
        .iter()
        .map(|(command, why)| format!("\n`{command}`: {why}"))
        .collect()
}
