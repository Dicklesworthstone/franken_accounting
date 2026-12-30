//! Cash that a person selects for the bank lines the exact law leaves open:
//! what might fit, the recorded proposal, its second person, and the setting
//! of a book that has nobody else.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use fa::bank::{
    BankLegPart, BankLineSuggestions, BankMatchCandidate, BankMatchReport, BankProposal,
    BankProposalLeg, BankProposalRequest, BankSelfConfirmationRecorded, CombinationSearchOutcome,
    SelectedBankMatch,
};
use fa_journal::rows::reversal_vid;
use fa_model::{EntryRef, Oid};
use fa_money::{Amount, UnitId};
use fa_policy::bank_matching::BankStatementLine;
use fgdb_types::VId;

use crate::args::Args;
use crate::cli::{Ctx, Fail, entry_review, hex, untrusted_text_json, usage};
use crate::json::{Json, obj, s};

use super::{
    admit, admit_human_writer, confirmation_fields, decision_ref_json, entry_ref_json, exact_vid,
    metadata_prefix, money, one_flag, render_amount, required,
};

pub(super) const PROPOSE_EXAMPLE: &str = "fa bank propose --import <manifest_oid> --line <ordinal>... --entry <entry-vid>:<leg-ordinal>[=<amount>]... --reason \"<why this cash explains the line>\" --grant privileged --json (bank match lists what might fit; --draft <name> instead of the grant records it in your own draft)";
pub(super) const CONFIRM_EXAMPLE: &str = "fa bank confirm --proposal <vid> --grant privileged --as <confirmer> --json (bank match lists the proposals that wait)";
pub(super) const SETTING_EXAMPLE: &str = "fa bank self-confirmation [--allow true|false --reason \"<why nobody else can>\" [--key K]] [--as-known-at HEAD|<seq>] --json";

/// The same-amount legs shown for one bank line, as many as combinations; the
/// count is of all of them, and `outstanding` lists every free leg.
const SHOWN_SAME_AMOUNT: usize = 3;

/// `<entry-vid>:<leg-ordinal>`, and what follows an `=`: the part it gives.
struct Selector<'a> {
    text: &'a str,
    entry: VId,
    leg_ordinal: u16,
    part: Option<&'a str>,
}

fn selectors(args: &Args) -> Result<Vec<Selector<'_>>, Fail> {
    let mut legs: Vec<Selector<'_>> = Vec::new();
    for text in args.flag_all("--entry") {
        let (leg, part) = match text.split_once('=') {
            Some((leg, part)) => (leg, Some(part.trim())),
            None => (text, None),
        };
        let parsed = leg.split_once(':').and_then(|(entry, ordinal)| {
            let entry = Some(entry).filter(|entry| entry.len() == 32)?;
            let entry = VId(u128::from_str_radix(entry, 16).ok()?);
            Some((entry, ordinal.parse::<u16>().ok()?))
        });
        let Some((entry, leg_ordinal)) = parsed else {
            return Err(usage(
                format!("--entry `{text}` does not name a cash leg as <entry-vid>:<leg-ordinal>"),
                PROPOSE_EXAMPLE,
            ));
        };
        if legs
            .iter()
            .any(|leg| (leg.entry, leg.leg_ordinal) == (entry, leg_ordinal))
        {
            return Err(usage(
                format!(
                    "--entry names cash leg {entry:032x}:{leg_ordinal} twice",
                    entry = entry.0
                ),
                "name each cash leg once, with the whole part it gives after an `=`",
            ));
        }
        legs.push(Selector {
            text,
            entry,
            leg_ordinal,
            part,
        });
    }
    if legs.is_empty() {
        return Err(usage("bank propose requires --entry", PROPOSE_EXAMPLE));
    }
    Ok(legs)
}

/// The selected lines as a proposal lists them: in statement order.
fn line_ordinals(args: &Args) -> Result<Vec<u32>, Fail> {
    let mut lines = BTreeSet::new();
    for text in args.flag_all("--line") {
        if !text.parse::<u32>().is_ok_and(|line| lines.insert(line)) {
            return Err(usage(
                format!("--line `{text}` is not the ordinal of one more bank line"),
                PROPOSE_EXAMPLE,
            ));
        }
    }
    if lines.is_empty() {
        return Err(usage("bank propose requires --line", PROPOSE_EXAMPLE));
    }
    Ok(lines.into_iter().collect())
}

/// `fa bank propose`: record which cash explains which bank lines, and why.
/// It claims nothing; someone else confirms it. With `--draft` it is a record
/// of the holder's own draft, which is all an agent may write.
pub(super) fn propose(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "bank propose selects bank lines and cash legs through flags",
            PROPOSE_EXAMPLE,
        ));
    }
    let manifest_oid = Oid(crate::document::hex32(
        required(args, "--import", PROPOSE_EXAMPLE)?,
        "--import",
    )?);
    let line_ordinals = line_ordinals(args)?;
    let selectors = selectors(args)?;
    let reason = required(args, "--reason", PROPOSE_EXAMPLE)?;
    let draft = args
        .flag("--draft")
        .map(|_| required(args, "--draft", PROPOSE_EXAMPLE))
        .transpose()?;
    let capability = ctx.capability(args, &["read", "post", "reconcile"])?;
    admit(&capability, true)?;
    let mut book = ctx.books.open_admitted(args, |book| {
        if let Some(name) = draft {
            book.admit_draft_bank(&capability, name)??;
            return Ok(());
        }
        fa_policy::admit_direct_write(&capability)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.preflight_intake(&capability, fa::IntakeAction::BankImport)??;
        Ok(())
    })?;
    let mut legs = Vec::with_capacity(selectors.len());
    for selector in &selectors {
        let part = selector
            .part
            .map(|part| {
                Amount::parse(part, &book.context().units)
                    .map_err(|error| error.to_string())
                    .and_then(|part| match part.mantissa {
                        1.. => Ok(part),
                        _ => Err("the part of a leg is a positive amount".into()),
                    })
                    .map_err(|error| {
                        usage(
                            format!("--entry `{}`: {error}", selector.text),
                            PROPOSE_EXAMPLE,
                        )
                    })
            })
            .transpose()?;
        legs.push(BankProposalLeg {
            entry: selector.entry,
            leg_ordinal: selector.leg_ordinal,
            part,
        });
    }
    let request = BankProposalRequest {
        manifest_oid,
        line_ordinals: line_ordinals.clone(),
        legs,
        reason: reason.to_string(),
    };
    let recorded = match draft {
        Some(name) => book.propose_bank_match_in_draft(&capability, name, request)??,
        None => book.propose_bank_match(&capability, request)??,
    };
    let proposal = &recorded.proposal;
    let ordinals: BTreeMap<_, _> = proposal
        .lines
        .iter()
        .map(|(line, _)| *line)
        .zip(line_ordinals)
        .collect();
    let fields = vec![
        ("proposal", proposal_json(proposal, &ordinals, true, &book)?),
        ("already_recorded", Json::Bool(recorded.already_recorded)),
    ];
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "bank_proposal_recorded",
        fields,
        &format!(
            "{} proposal {:032x}{}: {}{} for {}; it claims nothing until another person confirms it with `fa bank confirm --proposal {:032x} --grant privileged --as <confirmer>`",
            if recorded.already_recorded {
                "already recorded"
            } else {
                "recorded"
            },
            proposal.entry.0,
            draft.map_or(String::new(), |name| format!(
                " in draft {}",
                entry_review::plain(name)
            )),
            counted(proposal.legs.len(), "cash leg"),
            reversed_note(proposal),
            counted(proposal.lines.len(), "bank line"),
            proposal.entry.0,
        ),
    );
    Ok(())
}

/// `fa bank confirm --proposal`: the second person of a recorded selection.
pub(super) fn confirm(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "bank confirm takes its selection through flags",
            CONFIRM_EXAMPLE,
        ));
    }
    for flag in [
        "--import",
        "--line-ordinal",
        "--proposal-digest",
        "--source-known-at",
        "--date-window",
        "--proposer",
    ] {
        if args.flag(flag).is_some() {
            return Err(usage(
                format!(
                    "{flag} belongs to an exact match; --proposal alone names a recorded selection"
                ),
                CONFIRM_EXAMPLE,
            ));
        }
    }
    let proposal = exact_vid(
        required(args, "--proposal", CONFIRM_EXAMPLE)?,
        "--proposal",
        "--proposal must be the 32-hex id of a recorded proposal",
        CONFIRM_EXAMPLE,
    )?;
    let capability = ctx.capability(args, &["read", "reconcile"])?;
    admit(&capability, false)?;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_human_writer(book, &capability, "bank_match_confirmer")
    })?;
    let recorded = book.confirm_bank_proposal(&capability, proposal)??;
    let already_recorded = recorded.iter().all(|recorded| recorded.already_recorded);
    let alone = recorded.iter().any(|recorded| {
        let selected = recorded.confirmation.selected();
        selected.is_some_and(|selected| selected.self_confirmed_under.is_some())
    });
    let matches = recorded
        .iter()
        .map(|recorded| confirmation_fields(recorded, &book).map(obj))
        .collect::<Result<Vec<_>, _>>()?;
    let count = matches.len();
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "bank_proposal_confirmed",
        vec![
            ("proposal", s(vid(proposal))),
            ("matches", Json::Arr(matches)),
            ("already_recorded", Json::Bool(already_recorded)),
        ],
        &format!(
            "{} proposal {:032x} by {:032x}: {}{}; monetary entries are unchanged",
            if already_recorded {
                "already confirmed"
            } else {
                "confirmed"
            },
            proposal.0,
            recorded
                .first()
                .map_or(capability.holder(), |recorded| recorded
                    .confirmation
                    .confirmed_by)
                .0,
            counted(count, "matched bank line"),
            if alone {
                ", selected and confirmed by the same person under this book's setting"
            } else {
                ""
            },
        ),
    );
    Ok(())
}

/// `fa bank self-confirmation`: whether one person may confirm the matches
/// they selected. With `--allow` it records the answer; without, it reads.
pub(super) fn self_confirmation(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "bank self-confirmation takes its answer through --allow",
            SETTING_EXAMPLE,
        ));
    }
    let allowed = match one_flag(args, "--allow", SETTING_EXAMPLE)? {
        None => return show_self_confirmation(ctx, args),
        Some("true") => true,
        Some("false") => false,
        Some(other) => {
            return Err(usage(
                format!("--allow takes true or false, not `{other}`"),
                SETTING_EXAMPLE,
            ));
        }
    };
    if args.flag("--as-known-at").is_some() {
        return Err(usage(
            "--as-known-at reads the settings of an earlier prefix; --allow records one now",
            SETTING_EXAMPLE,
        ));
    }
    let reason = required(args, "--reason", SETTING_EXAMPLE)?;
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "schema_change"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_rea_change(who, &capability)??;
        crate::rea::admit_read(book, who, &capability)
    })?;
    let key = match one_flag(args, "--key", SETTING_EXAMPLE)? {
        Some(key) => key.to_string(),
        None => {
            let (_, settings) = book.bank_self_confirmations(&capability, None)??;
            format!("bank-self-confirmation:{}", settings.len())
        }
    };
    let recorded =
        book.record_bank_self_confirmation(&capability, allowed, reason, key.as_bytes())??;
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "bank_self_confirmation_recorded",
        vec![
            ("setting", setting_json(&recorded)),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
        ],
        &format!(
            "{}{} (control {:032x}, recorded at {})",
            answer(recorded.setting.allowed),
            if recorded.already_recorded {
                "; nothing was written"
            } else {
                ""
            },
            recorded.entry.0,
            recorded.recorded_at.0,
        ),
    );
    Ok(())
}

fn show_self_confirmation(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    for flag in ["--reason", "--key"] {
        if args.flag(flag).is_some() {
            return Err(usage(
                format!("{flag} belongs to a new setting, which needs --allow true or false"),
                SETTING_EXAMPLE,
            ));
        }
    }
    let known_at = metadata_prefix(args, SETTING_EXAMPLE)?;
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["read"])?;
    let mut read = None;
    let book = ctx.books.open_admitted_unstamped(args, |book| {
        crate::rea::admit_read(book, who, &capability)?;
        read = Some(book.bank_self_confirmations(&capability, known_at)??);
        Ok(())
    })?;
    let (at, settings) =
        read.ok_or_else(|| Fail::Internal("admitted bank settings are absent".into()))?;
    let allowed = settings.last().is_some_and(|last| last.setting.allowed);
    ctx.out.at_prefix(&book, at);
    ctx.out.event(
        "bank_self_confirmations",
        vec![
            ("known_at", Json::Int(i128::from(at.0))),
            ("allowed", Json::Bool(allowed)),
            (
                "settings",
                Json::Arr(settings.iter().map(setting_json).collect()),
            ),
        ],
        &format!(
            "{} at {}, after {}",
            answer(allowed),
            at.0,
            counted(settings.len(), "recorded setting"),
        ),
    );
    Ok(())
}

const fn answer(allowed: bool) -> &'static str {
    if allowed {
        "whoever recorded this setting may confirm the bank matches they selected themselves; reconciliations count such matches apart"
    } else {
        "a bank match that a person selected needs a second person to confirm it"
    }
}

fn vid(vid: VId) -> String {
    format!("{:032x}", vid.0)
}

pub(super) fn counted(count: usize, what: &str) -> String {
    format!("{count} {what}{}", if count == 1 { "" } else { "s" })
}

fn setting_json(recorded: &BankSelfConfirmationRecorded) -> Json {
    let setting = &recorded.setting;
    let entry = vid(recorded.entry);
    obj(vec![
        ("generation", Json::Int(i128::from(setting.generation))),
        ("allowed", Json::Bool(setting.allowed)),
        (
            "reason",
            untrusted_text_json(Some(setting.reason.clone()), format!("E:{entry}")),
        ),
        ("control_entry", s(entry)),
        ("set_by", s(vid(recorded.set_by))),
        ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
    ])
}

/// A leg of a selection. Its amounts carry the sign of what they did to the
/// bank account.
fn leg_fields(
    entry_ref: &EntryRef,
    leg_ordinal: u16,
    part: BankLegPart,
    unit: UnitId,
    book: &fa::Book,
) -> Result<Vec<(&'static str, Json)>, Fail> {
    Ok(vec![
        ("entry_ref", entry_ref_json(entry_ref)),
        ("leg_ordinal", Json::Int(i128::from(leg_ordinal))),
        ("leg_amount", money(part.leg, unit, book)?),
        ("amount", money(part.taken, unit, book)?),
    ])
}

pub(super) fn reversed_by(reversal: Option<VId>) -> (&'static str, Json) {
    let reversal = reversal.map_or(Json::Null, |reversal| s(vid(reversal)));
    ("reversed_by", reversal)
}

/// What a second person has to know besides the reason: some of the cash
/// belongs to entries that the book had taken back.
fn reversed_note(proposal: &BankProposal) -> String {
    match proposal.reversed.len() {
        0 => String::new(),
        1 => ", 1 of whose entries was reversed".into(),
        count => format!(", {count} of whose entries were reversed"),
    }
}

/// The `bank_proposal` shape. `ordinals` gives the place of the statement's
/// lines, where the reader has the statement and it holds the line.
fn proposal_json(
    proposal: &BankProposal,
    ordinals: &BTreeMap<Oid, u32>,
    confirmable: bool,
    book: &fa::Book,
) -> Result<Json, Fail> {
    let entry = vid(proposal.entry);
    let mut lines = Vec::with_capacity(proposal.lines.len());
    for (line, amount) in &proposal.lines {
        let ordinal = ordinals.get(line);
        lines.push(obj(vec![
            (
                "line_ordinal",
                ordinal.map_or(Json::Null, |ordinal| Json::Int(i128::from(*ordinal))),
            ),
            ("bank_line_id", s(hex(&line.0))),
            ("amount", money(*amount, proposal.unit, book)?),
        ]));
    }
    let mut legs = Vec::with_capacity(proposal.legs.len());
    for (entry_ref, leg_ordinal, part) in &proposal.legs {
        let mut fields = leg_fields(entry_ref, *leg_ordinal, *part, proposal.unit, book)?;
        let entry = entry_ref.vid;
        let reversed = proposal.reversed.contains(&entry);
        fields.push(reversed_by(reversed.then(|| reversal_vid(entry))));
        legs.push(obj(fields));
    }
    Ok(obj(vec![
        ("proposal", s(&entry)),
        ("proposal_digest", s(hex(&proposal.digest))),
        (
            "document_oid",
            proposal
                .document
                .map_or(Json::Null, |document| s(hex(&document.0))),
        ),
        ("draft", proposal.draft.as_ref().map_or(Json::Null, s)),
        ("recorded_at", Json::Int(i128::from(proposal.recorded_at.0))),
        ("proposer", s(vid(proposal.proposer))),
        ("manifest_oid", s(hex(&proposal.bank_import.0))),
        (
            "reason",
            untrusted_text_json(Some(proposal.reason.clone()), format!("E:{entry}")),
        ),
        ("lines", Json::Arr(lines)),
        ("legs", Json::Arr(legs)),
        (
            "confirmation_command",
            if confirmable {
                s(format!(
                    "fa bank confirm --proposal {entry} --grant privileged --as <confirmer> --json"
                ))
            } else {
                Json::Null
            },
        ),
    ]))
}

/// What a draft proposes: a line for each selection, and the `bank_proposal`
/// shapes. Discarding the draft withdrew them, which leaves nothing to
/// confirm.
pub(crate) fn drafted_proposals(
    proposals: &[BankProposal],
    discarded: bool,
    book: &fa::Book,
) -> Result<(Vec<String>, Vec<Json>), Fail> {
    let mut lines = Vec::with_capacity(proposals.len());
    let mut shapes = Vec::with_capacity(proposals.len());
    for proposal in proposals {
        let total = proposal
            .lines
            .iter()
            .try_fold(0_i128, |total, (_, amount)| total.checked_add(*amount))
            .ok_or_else(|| Fail::Internal("a bank match proposal exceeds its amounts".into()))?;
        let next = if discarded {
            "The draft was discarded, which withdrew what nobody had confirmed".to_string()
        } else {
            format!(
                "Another person confirms it with `fa bank confirm --proposal {} --grant privileged --as <confirmer>`",
                vid(proposal.entry)
            )
        };
        lines.push(format!(
            "Proposes that bank import {} shows recorded cash: {} of {} in all, {}{}. Reason: {}. {next}",
            hex(&proposal.bank_import.0),
            counted(proposal.lines.len(), "bank line"),
            render_amount(total, proposal.unit, book)?,
            counted(proposal.legs.len(), "cash leg"),
            reversed_note(proposal),
            entry_review::plain(&proposal.reason),
        ));
        shapes.push(proposal_json(proposal, &BTreeMap::new(), !discarded, book)?);
    }
    Ok((lines, shapes))
}

/// The proposals of this statement that wait for a second person.
pub(super) fn open_proposals_json(
    report: &BankMatchReport,
    book: &fa::Book,
) -> Result<Vec<Json>, Fail> {
    if report.open_proposals.is_empty() {
        return Ok(Vec::new());
    }
    let mut ordinals = BTreeMap::new();
    for line in &report.lines {
        let id = line.oid().map_err(|e| Fail::Internal(e.to_string()))?;
        ordinals.insert(id, line.line_ordinal);
    }
    report
        .open_proposals
        .iter()
        .map(|proposal| proposal_json(proposal, &ordinals, true, book))
        .collect()
}

/// The `bank_match_selection` shape: what a confirmed selection rests on.
pub(super) fn selection_json(selected: &SelectedBankMatch, book: &fa::Book) -> Result<Json, Fail> {
    let unit = selected.line_amount.unit;
    let mut legs = Vec::with_capacity(selected.legs.len());
    for leg in &selected.legs {
        let mut fields = leg_fields(&leg.entry_ref, leg.leg_ordinal, leg.part, unit, book)?;
        fields.push(("leg_generation", Json::Int(i128::from(leg.generation))));
        fields.push((
            "previous_leg_unmatch",
            leg.previous_unmatch
                .as_ref()
                .map_or(Json::Null, decision_ref_json),
        ));
        legs.push(obj(fields));
    }
    Ok(obj(vec![
        ("proposal", s(vid(selected.proposal_entry))),
        (
            "line_amount",
            money(selected.line_amount.mantissa, unit, book)?,
        ),
        ("legs", Json::Arr(legs)),
        (
            "self_confirmed_under",
            selected
                .self_confirmed_under
                .map_or(Json::Null, |setting| s(vid(setting))),
        ),
    ]))
}

/// Where the reader of a report can record a selection from it.
#[derive(Clone, Copy)]
pub(super) enum Records<'a> {
    /// The book itself. `grant` ends each printed command: ` --grant privileged`,
    /// or nothing for the holder of a token, which refuses that flag.
    Trunk { grant: &'static str },
    /// The reader's own draft. A selection names recorded cash, so what the
    /// draft itself plans cannot be selected.
    Draft {
        name: &'a str,
        planned: &'a [EntryRef],
    },
    /// The book does not hold the statement, or the draft is someone else's.
    Nowhere,
}

/// The command that compares this statement again under a date window of `days`.
pub(super) fn look_again(report: &BankMatchReport, days: u32, grant: &str) -> String {
    format!(
        "fa bank match --import {} --date-window {days}{grant}",
        hex(&report.manifest_oid.0),
    )
}

/// How the cash legs that might explain one open bank line are shown.
pub(super) struct Suggested<'a> {
    pub report: &'a BankMatchReport,
    pub line: &'a BankStatementLine,
    /// Where the bank's words come from.
    pub source: &'a str,
    pub records: Records<'a>,
}

impl Suggested<'_> {
    fn candidate(&self, ordinal: u64) -> Result<&BankMatchCandidate, Fail> {
        self.report
            .leg(ordinal)
            .ok_or_else(|| Fail::Internal("a bank suggestion names no candidate".into()))
    }

    /// The command that looks again under a date window of `days`, for a reader
    /// who can confirm what it finds.
    fn look_again(&self, days: u32) -> Json {
        match self.records {
            Records::Trunk { grant } => {
                s(format!("{} --json", look_again(self.report, days, grant)))
            }
            Records::Draft { .. } | Records::Nowhere => Json::Null,
        }
    }

    fn leg(
        &self,
        leg: &BankMatchCandidate,
        book: &fa::Book,
    ) -> Result<Vec<(&'static str, Json)>, Fail> {
        let candidate = &leg.candidate;
        let days = i64::from(self.line.booking_date.0) - i64::from(candidate.effective_date.0);
        let unit = candidate.amount.unit;
        Ok(vec![
            ("entry_ref", entry_ref_json(&candidate.entry_ref)),
            ("leg_ordinal", Json::Int(i128::from(leg.leg_ordinal))),
            ("effective_date", s(candidate.effective_date.render())),
            ("date_delta_days", Json::Int(i128::from(days))),
            ("leg_amount", money(candidate.amount.mantissa, unit, book)?),
            ("amount", money(self.report.left_of(leg), unit, book)?),
            reversed_by(leg.reversed_by),
        ])
    }

    /// The command that proposes `legs` for the line, all that is left of
    /// each; `Null` where there is a choice to make first, or nothing the
    /// reader could record.
    fn command(&self, legs: Option<&[&BankMatchCandidate]>, book: &fa::Book) -> Result<Json, Fail> {
        let Some(legs) = legs else {
            return Ok(Json::Null);
        };
        let place = match self.records {
            Records::Trunk { grant } => grant.to_string(),
            Records::Draft { name, planned }
                if legs
                    .iter()
                    .all(|leg| !planned.contains(&leg.candidate.entry_ref)) =>
            {
                format!(" --draft {}", entry_review::flag_name(name))
            }
            Records::Draft { .. } | Records::Nowhere => return Ok(Json::Null),
        };
        let mut command = format!(
            "fa bank propose --import {} --line {}",
            hex(&self.report.manifest_oid.0),
            self.line.line_ordinal,
        );
        for leg in legs {
            let amount = leg.candidate.amount;
            let key = format!("{}:{}", vid(leg.candidate.entry_ref.vid), leg.leg_ordinal);
            let left = self.report.left_of(leg);
            let written = if left == amount.mantissa {
                write!(command, " --entry {key}")
            } else {
                let left = render_amount(left, amount.unit, book)?;
                write!(command, " --entry \"{key}={left}\"")
            };
            written.map_err(|e| Fail::Internal(e.to_string()))?;
        }
        write!(
            command,
            " --reason \"<why this cash explains the line>\"{place} --json"
        )
        .map_err(|e| Fail::Internal(e.to_string()))?;
        Ok(s(command))
    }

    /// The `bank_line_suggestions` shape.
    pub(super) fn json(
        &self,
        suggestions: &BankLineSuggestions,
        book: &fa::Book,
    ) -> Result<Json, Fail> {
        let misses = &suggestions.exact_amount_near_misses;
        let wider = self.report.wider_window(misses);
        let mut same_amount = Vec::new();
        for miss in misses.iter().take(SHOWN_SAME_AMOUNT) {
            let leg = self.candidate(miss.entry_ordinal)?;
            let mut fields = self.leg(leg, book)?;
            fields.push((
                "why_not_exact",
                untrusted_text_json(Some(miss.rejection_reason.clone()), self.source.to_string()),
            ));
            let wider = wider.filter(|(ordinal, _)| *ordinal == miss.entry_ordinal);
            fields.push((
                "match_command",
                wider.map_or(Json::Null, |(_, days)| self.look_again(days)),
            ));
            let only = [leg];
            let only = (misses.len() == 1).then_some(only.as_slice());
            fields.push(("proposal_command", self.command(only, book)?));
            same_amount.push(obj(fields));
        }
        let (search, count, found, over) = match &suggestions.combinations {
            CombinationSearchOutcome::None => ("none", Some(0), Vec::new(), None),
            CombinationSearchOutcome::Unique { entry_ordinals } => {
                ("unique", Some(1), vec![entry_ordinals], None)
            }
            CombinationSearchOutcome::Ambiguous {
                total_count,
                first_three,
            } => (
                "ambiguous",
                Some(*total_count),
                first_three.iter().collect(),
                None,
            ),
            CombinationSearchOutcome::TooManyCandidates { count, limit } => {
                ("not_searched", None, Vec::new(), Some((*count, *limit)))
            }
        };
        let mut combinations = Vec::with_capacity(found.len());
        for ordinals in found {
            let legs = ordinals
                .iter()
                .map(|ordinal| self.candidate(*ordinal))
                .collect::<Result<Vec<_>, _>>()?;
            let shown = legs
                .iter()
                .map(|leg| self.leg(leg, book).map(obj))
                .collect::<Result<Vec<_>, _>>()?;
            let only = (count == Some(1)).then_some(legs.as_slice());
            combinations.push(obj(vec![
                ("legs", Json::Arr(shown)),
                ("proposal_command", self.command(only, book)?),
            ]));
        }
        let number = |value: Option<usize>| value.map_or(Json::Null, |v| Json::Int(v as i128));
        Ok(obj(vec![
            ("same_amount_count", number(Some(misses.len()))),
            ("same_amount", Json::Arr(same_amount)),
            ("combination_search", s(search)),
            (
                "combination_count",
                count.map_or(Json::Null, |count| Json::Int(i128::from(count))),
            ),
            ("combinations", Json::Arr(combinations)),
            ("combinable_legs", number(over.map(|(legs, _)| legs))),
            ("combinable_limit", number(over.map(|(_, limit)| limit))),
        ]))
    }
}

/// Whether a line has something a person might select.
pub(super) fn suggests(suggestions: &BankLineSuggestions) -> bool {
    !suggestions.exact_amount_near_misses.is_empty()
        || matches!(
            suggestions.combinations,
            CombinationSearchOutcome::Unique { .. } | CombinationSearchOutcome::Ambiguous { .. }
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(values: &[&str]) -> Args {
        let mut argv = vec!["bank".to_string(), "propose".into()];
        argv.extend(values.iter().map(|value| (*value).to_string()));
        let registry = crate::verbs::registry().unwrap();
        crate::args::parse(&argv, &registry.value_flags(), &registry.switches()).unwrap()
    }

    #[test]
    fn a_cash_leg_is_named_by_entry_and_ordinal_with_the_part_it_gives() {
        let entry = format!("{:032x}", 0xabc);
        let whole = format!("{entry}:1");
        let part = format!("{entry}:0=80.00 USD");
        let args = parsed(&["--entry", &whole, "--entry", &part]);
        let legs = selectors(&args).unwrap_or_else(|_| panic!("both selectors are well formed"));
        let read: Vec<_> = legs
            .iter()
            .map(|leg| (leg.entry.0, leg.leg_ordinal, leg.part))
            .collect();
        assert_eq!(read, [(0xabc, 1, None), (0xabc, 0, Some("80.00 USD"))]);

        let twice = parsed(&["--entry", &whole, "--entry", &format!("{whole}=1.00 USD")]);
        assert!(selectors(&twice).is_err());
        assert!(selectors(&parsed(&[])).is_err());
        for bad in [
            "abc:1",
            &entry,
            &format!("{entry}:x"),
            &format!("{entry}:70000"),
        ] {
            assert!(selectors(&parsed(&["--entry", bad])).is_err(), "{bad}");
        }
    }

    #[test]
    fn bank_lines_are_named_once_each_by_their_ordinals() {
        let args = parsed(&["--line", "3", "--line", "1"]);
        assert_eq!(line_ordinals(&args).ok(), Some(vec![1, 3]));
        for bad in [&["--line", "1", "--line", "1"][..], &["--line", "-1"], &[]] {
            assert!(line_ordinals(&parsed(bad)).is_err(), "{bad:?}");
        }
    }
}
