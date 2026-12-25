//! The one screen a planned entry is reviewed on (plan §15.2, bead
//! fa-r8zg.43): `fa draft show`, `fa scenario show` and `fa approve --review`
//! print the same content, as text and as robot data. What a reader may see
//! was decided by [`fa::Book::review_entries`]; nothing is filtered here.
//!
//! Preparers write the descriptions and memos, and the reader is about to
//! approve them. The text form quotes and escapes every such string, so none
//! can add a line of its own or move the cursor.

use std::ops::Range;

use fa::book::Book;
use fa::{DraftDiff, DraftEffects, ReviewAttention, ReviewedEntry, ReviewedText};
use fa_model::{EntryOrigin, EntryPayload};
use fa_money::{Amount, UnitId};
use fa_policy::Capability;
use fa_registry::evidence_policy::EvidencePolicy;
use fgdb_types::VId;

use crate::args::Args;
use crate::json::{Json, obj, s};

use super::plan_commit::{self, plan_warnings_json};
use super::{
    Fail, hex, registered_unit_code, render_amount, side_name, units_at_known_at,
    untrusted_text_json, usage,
};

/// How many entries one screen shows unless asked for more.
const DEFAULT_ENTRIES: usize = 50;
/// How many attention lines the text form prints. The robot form has all.
const MAX_ATTENTION_LINES: usize = 50;

/// A command about the plan `name` that can be run as printed. A name may
/// hold spaces and quotes or start with a dash, so it comes last. A name with
/// characters the screen spells out can't be copied from it: `<name>` stands
/// in for it.
pub(crate) fn command(command: &str, name: &str, flags: &str) -> String {
    let word = printed_name(name);
    let dashed = word.is_some() && name.starts_with('-');
    let mut line = format!("fa {command}");
    for word in [flags, if dashed { "--" } else { "" }] {
        if !word.is_empty() {
            line.push(' ');
            line.push_str(word);
        }
    }
    line.push(' ');
    line.push_str(word.as_deref().unwrap_or("<name>"));
    line
}

/// `name` as the value of a flag in a printed command, on the same terms. A
/// name that starts with a dash would read as the next flag there.
pub(crate) fn flag_name(name: &str) -> String {
    printed_name(name)
        .filter(|_| !name.starts_with('-'))
        .unwrap_or_else(|| "<name>".into())
}

/// `name` as one word of a command, unless the screen spells out a character
/// of it.
fn printed_name(name: &str) -> Option<String> {
    let printable = plain(name).replace("\\\\", "\\") == name;
    printable.then(|| {
        if fa_journal::refusal::command_word(name) == name {
            name.to_string()
        } else {
            super::bound_admission::quoted_argument(name)
        }
    })
}

/// The entries of a plan of `total` this command shows: `--all`, or
/// `--limit` of them from `--offset`. `show` is its verb and subcommand.
pub(crate) fn page(
    args: &Args,
    total: usize,
    show: &str,
    name: &str,
) -> Result<Range<usize>, Fail> {
    let (limit, offset) = (args.flag("--limit"), args.flag("--offset"));
    for flag in ["--limit", "--offset"] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("{flag} may be supplied only once"),
                command(show, name, ""),
            ));
        }
    }
    if args.switch("--all") {
        if limit.is_some() || offset.is_some() {
            return Err(usage(
                "--all shows every entry; it takes neither --limit nor --offset",
                command(show, name, "--all"),
            ));
        }
        return Ok(0..total);
    }
    let limit = match limit {
        None => DEFAULT_ENTRIES,
        Some(raw) => raw
            .parse::<usize>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| {
                usage(
                    format!("--limit `{raw}` is not a positive number of entries"),
                    command(show, name, &format!("--limit {DEFAULT_ENTRIES}")),
                )
            })?,
    };
    let start = match offset {
        None => 0,
        Some(raw) => raw
            .parse::<usize>()
            .ok()
            .filter(|n| *n == 0 || *n < total)
            .ok_or_else(|| {
                usage(
                    format!("--offset `{raw}` is not the position of one of the {total} entries"),
                    command(show, name, "--offset 0"),
                )
            })?,
    };
    Ok(start..start.saturating_add(limit).min(total))
}

/// Refuse the paging flags on a subcommand that shows no entries.
pub(crate) fn refuse_paging(args: &Args, sub: Option<&str>, show: &str) -> Result<(), Fail> {
    if sub != Some("show")
        && (args.switch("--all")
            || args.flag("--limit").is_some()
            || args.flag("--offset").is_some())
    {
        return Err(usage(
            "--limit, --offset and --all page through `show` only",
            show,
        ));
    }
    Ok(())
}

/// Where the shown entries start, and where the next page would.
pub(crate) fn page_fields(page: &Range<usize>, total: usize) -> [(&'static str, Json); 2] {
    [
        ("offset", Json::Int(page.start as i128)),
        (
            "next_offset",
            if page.end < total {
                Json::Int(page.end as i128)
            } else {
                Json::Null
            },
        ),
    ]
}

/// Name the entries a page leaves out, and the command that shows them.
pub(crate) fn omitted_line(
    page: &Range<usize>,
    total: usize,
    show: &str,
    name: &str,
) -> Option<String> {
    let shown = page.len();
    (shown < total).then(|| {
        let next = if page.end < total {
            let next = command(show, name, &format!("--offset {}", page.end));
            format!("{next}, or ")
        } else {
            String::new()
        };
        format!(
            "  ... {} of {total} planned entries not shown: {next}{}",
            total - shown,
            command(show, name, "--all")
        )
    })
}

fn quoted(text: &str) -> String {
    format!("{text:?}")
}

/// `text` without quotes around it. Every character that prints nothing, moves
/// the cursor or turns the direction of the text is spelled out, and so is a
/// backslash, which marks them.
pub(crate) fn plain(text: &str) -> String {
    let escaped = quoted(text);
    escaped[1..escaped.len() - 1].replace("\\\"", "\"")
}

/// An account's code and, in quotes, its name: both are someone's text, and
/// neither may read as part of this screen.
fn account(code: &str, name: &str) -> String {
    let code = if !code.is_empty() && code.chars().all(|c| c.is_ascii_graphic()) {
        code.to_string()
    } else {
        quoted(code)
    };
    if name.is_empty() {
        code
    } else {
        format!("{code} {}", quoted(name))
    }
}

fn text_json(text: Option<&ReviewedText>, source: String) -> (Json, &'static str) {
    match text {
        Some(ReviewedText::Shown(text)) if !text.is_empty() => {
            (untrusted_text_json(Some(text.clone()), source), "shown")
        }
        None | Some(ReviewedText::Shown(_)) => (Json::Null, "none"),
        Some(ReviewedText::Erased) => (Json::Null, "erased"),
        Some(ReviewedText::Withheld) => (Json::Null, "withheld"),
    }
}

pub(crate) fn text_human(text: &ReviewedText) -> String {
    match text {
        ReviewedText::Shown(text) => quoted(text),
        ReviewedText::Erased => "[erased]".into(),
        ReviewedText::Withheld => "[outside your scope]".into(),
    }
}

fn evidence_policy() -> Result<&'static EvidencePolicy, Fail> {
    EvidencePolicy::shared_embedded()
        .map_err(|e| Fail::Internal(format!("evidence_policy.toml: {e}")))
}

/// A cited document's registered role name, and its kind and grade names
/// once the book holds it.
fn document_names(
    policy: &EvidencePolicy,
    document: &fa::ReviewedDocument,
) -> (String, Option<(String, String)>) {
    let unnamed = |tag: u8| format!("tag {tag}");
    let role = policy
        .role_by_tag(document.role)
        .map_or_else(|| unnamed(document.role), |role| role.name.clone());
    let recorded = document.recorded.as_ref().map(|recorded| {
        (
            policy
                .kind_by_tag(recorded.kind)
                .map_or_else(|| unnamed(recorded.kind), |kind| kind.name.clone()),
            policy
                .grade_by_tag(recorded.grade)
                .map_or_else(|| unnamed(recorded.grade), |grade| grade.name.clone()),
        )
    });
    (role, recorded)
}

/// A planned entry, as the command that shows it holds it.
pub(crate) struct Planned<'a> {
    /// The entry it will be once posted.
    pub(crate) vid: VId,
    pub(crate) proposal: &'a EntryPayload,
    /// Are its amounts the ones that post? The balancing leg of a scenario,
    /// or of a draft planned by an older release, still carries the amount
    /// that was asked for.
    pub(crate) amounts_settled: bool,
}

/// One reviewed entry, as the `reviewed_entry` shape and as indented text
/// below the line that heads it.
pub(crate) fn entry(
    book: &Book,
    planned: &Planned<'_>,
    reviewed: &ReviewedEntry,
) -> Result<(Json, Vec<String>), Fail> {
    let policy = evidence_policy()?;
    let mut lines = Vec::new();
    let mut legs = Vec::with_capacity(reviewed.legs.len());
    for leg in &reviewed.legs {
        let (json, text) = reviewed_leg(book, planned, leg, reviewed.whole)?;
        legs.push(json);
        lines.extend(text);
    }
    if reviewed.hidden_legs > 0 {
        lines.push(format!(
            "    {} leg(s) outside your capability's scope, not shown",
            reviewed.hidden_legs
        ));
    }
    let terms = if reviewed.whole {
        let (terms, text) = Terms::of(book, planned, reviewed)?;
        lines.extend(text.iter().map(|line| format!("    {}", plain(line))));
        terms
    } else {
        lines.push(
            "    not shown, as you do not reach all of this entry: anything it settles, reverses, releases or schedules"
                .into(),
        );
        Terms::withheld()
    };
    match &reviewed.documents {
        None => lines.push("    evidence: not shown to this capability".into()),
        Some(documents) if documents.is_empty() => lines.push("    evidence: none".into()),
        Some(documents) => {
            for document in documents {
                let oid = hex(&document.oid.0);
                lines.push(match document_names(policy, document) {
                    (role, Some((kind, grade))) => {
                        format!("    evidence: {oid} ({kind}, grade {grade}, as {role})")
                    }
                    (role, None) => {
                        format!("    evidence: {oid} (not recorded in this book yet, as {role})")
                    }
                });
            }
        }
    }
    if let Some(warnings) = &reviewed.warnings {
        for warning in &warnings.warnings {
            lines.push(format!(
                "    warning {}: {}",
                warning.kind.name(),
                plain(&warning.message)
            ));
        }
        for (kind, reason) in &warnings.unchecked {
            lines.push(format!("    not checked {}: {reason}", kind.name()));
        }
    }
    let documents = reviewed.documents.as_ref().map_or(Json::Null, |documents| {
        Json::Arr(
            documents
                .iter()
                .map(|document| {
                    let (role, names) = document_names(policy, document);
                    let (kind, grade) = names.map_or((Json::Null, Json::Null), |(kind, grade)| {
                        (s(kind), s(grade))
                    });
                    obj(vec![
                        ("document_oid", s(hex(&document.oid.0))),
                        ("role", s(role)),
                        ("recorded", Json::Bool(document.recorded.is_some())),
                        ("kind", kind),
                        ("grade", grade),
                        (
                            "mime",
                            document
                                .recorded
                                .as_ref()
                                .map_or(Json::Null, |recorded| s(&recorded.mime)),
                        ),
                    ])
                })
                .collect(),
        )
    });
    let (warnings, unchecked) = reviewed
        .warnings
        .as_ref()
        .map_or((Json::Null, Json::Null), plan_warnings_json);
    let (description, description_state) = text_json(
        Some(&reviewed.description),
        format!("E:{:032x}", planned.vid.0),
    );
    let mut fields = vec![
        ("whole", Json::Bool(reviewed.whole)),
        ("period", reviewed.period.as_ref().map_or(Json::Null, s)),
        ("description", description),
        ("description_state", s(description_state)),
        ("legs", Json::Arr(legs)),
        ("hidden_legs", Json::Int(reviewed.hidden_legs as i128)),
    ];
    fields.extend(terms.0);
    fields.extend([
        ("documents", documents),
        ("warnings", warnings),
        ("unchecked", unchecked),
    ]);
    Ok((obj(fields), lines))
}

/// One leg the reader reaches. `whole`: the reader reaches the others too, so
/// what this one settles may be shown.
fn reviewed_leg(
    book: &Book,
    planned: &Planned<'_>,
    leg: &fa::ReviewedLeg,
    whole: bool,
) -> Result<(Json, Vec<String>), Fail> {
    let units = &book.context().units;
    let retained = planned
        .proposal
        .legs
        .get(leg.ordinal)
        .ok_or_else(|| Fail::Internal("a reviewed leg is missing from its entry".into()))?;
    let amount = render_amount(leg.amount, units)?;
    let base = retained
        .base_amount
        .map(|amount| render_amount(amount, units))
        .transpose()?;
    let mut line = format!(
        "    {:<6}  {}  {amount}",
        side_name(leg.side),
        account(&leg.code, &leg.name)
    );
    if let Some(base) = &base {
        line.push_str(&format!("; functional {base}"));
    }
    if !leg.dimensions.is_empty() {
        let named: Vec<String> = leg
            .dimensions
            .iter()
            .map(|value| {
                let code = value.code.as_ref().map_or_else(
                    || format!("{:032x} (not in this book)", value.value.0),
                    |code| plain(code),
                );
                format!("{}:{code}", crate::dimension::code_of(value.dimension))
            })
            .collect();
        line.push_str(&format!("  [{}]", named.join(", ")));
    }
    if let Some(memo) = &leg.memo {
        line.push_str(&format!("  memo={}", text_human(memo)));
    }
    let mut lines = vec![line];
    let mut settles = Vec::new();
    for settlement in retained.settles.iter().filter(|_| whole) {
        let amount = render_amount(settlement.amount, units)?;
        lines.push(format!(
            "      applies {amount} to {:032x}:{}",
            settlement.target.vid.0, settlement.ordinal
        ));
        settles.push(obj(vec![
            ("entry", s(format!("{:032x}", settlement.target.vid.0))),
            ("entry_digest", s(hex(&settlement.target.entry_digest))),
            ("ordinal", Json::Int(i128::from(settlement.ordinal))),
            ("amount", s(amount)),
        ]));
    }
    let dimensions = leg
        .dimensions
        .iter()
        .map(|value| {
            obj(vec![
                ("dimension", s(crate::dimension::code_of(value.dimension))),
                ("value", s(format!("{:032x}", value.value.0))),
                ("code", value.code.as_ref().map_or(Json::Null, s)),
            ])
        })
        .collect();
    let (memo, memo_state) = text_json(
        leg.memo.as_ref(),
        format!("E:{:032x}:L{}", planned.vid.0, leg.ordinal),
    );
    let json = obj(vec![
        ("ordinal", Json::Int(leg.ordinal as i128)),
        ("account", s(&leg.code)),
        ("name", s(&leg.name)),
        ("account_vid", s(format!("{:032x}", leg.account.0))),
        ("side", s(side_name(leg.side))),
        ("amount", s(amount)),
        ("base_amount", base.map_or(Json::Null, s)),
        (
            "settles",
            if whole {
                Json::Arr(settles)
            } else {
                Json::Null
            },
        ),
        ("dimensions", Json::Arr(dimensions)),
        ("memo", memo),
        ("memo_state", s(memo_state)),
    ]);
    Ok((json, lines))
}

/// What an entry says besides its legs: the fields of `reviewed_entry` that
/// only a reader of the whole entry is shown.
struct Terms(Vec<(&'static str, Json)>);

impl Terms {
    const FIELDS: [&'static str; 14] = [
        "document_date",
        "reverse_on",
        "balancing",
        "valuation",
        "application",
        "fx_differences",
        "supersedes",
        "resolves",
        "disposition",
        "proportional_post",
        "timeout_ns",
        "lot_disposal",
        "derivation",
        "other_terms",
    ];

    fn withheld() -> Self {
        Self(Self::FIELDS.map(|field| (field, Json::Null)).into())
    }

    fn of(
        book: &Book,
        planned: &Planned<'_>,
        reviewed: &ReviewedEntry,
    ) -> Result<(Self, Vec<String>), Fail> {
        let proposal = planned.proposal;
        let units = &book.context().units;
        let mut lines = Vec::new();

        if let Some(day) = proposal.document_date {
            lines.push(format!("document dated {}", day.render()));
        }
        if let Some(day) = reviewed.reverse_on {
            lines.push(format!("asks to be reversed on {}", day.render()));
        }
        let balancing = balancing(planned, units)?;
        lines.extend(balancing.iter().map(|(_, line)| line.clone()));
        let valuation = plan_commit::valuation_json(proposal, units)?;
        let (application, text) = crate::application::review(proposal)?;
        lines.extend(text);
        let (fx_differences, text) = crate::fx::settlement_difference_review(proposal)?;
        lines.extend(text);
        let (supersedes, text) = plan_commit::supersession(proposal)?;
        lines.extend(text);

        let (resolves, disposition) = plan_commit::resolution(proposal);
        if let Some(target) = resolves {
            lines.push(format!(
                "{} the reservation {:032x}",
                disposition.unwrap_or("resolves"),
                target.0
            ));
        }
        let proportional = plan_commit::proportional_post(book, proposal)?;
        lines.extend(proportional.iter().map(|(_, line)| line.clone()));
        let timeout = proposal
            .pending
            .as_ref()
            .and_then(|pending| pending.timeout_ns);
        if let Some(timeout) = timeout {
            lines.push(format!(
                "reserves its amounts for {}, then releases them",
                duration(timeout)
            ));
        }

        let lot_disposal = plan_commit::lot_disposal(proposal, units, |vid| {
            reviewed
                .legs
                .iter()
                .find(|leg| leg.account == vid)
                .map(|leg| leg.code.clone())
        })?;
        lines.extend(lot_disposal.iter().map(|(_, line)| line.clone()));
        let derivation = plan_commit::rule_origin(proposal);
        lines.extend(derivation.iter().map(|(_, line)| line.clone()));
        let other = other_terms(proposal);
        if !other.is_empty() {
            lines.push(format!(
                "also carries, not spelled out here: {}",
                other.join("; ")
            ));
        }

        let json = |term: Option<(Json, String)>| term.map_or(Json::Null, |(json, _)| json);
        let values: [Json; Self::FIELDS.len()] = [
            proposal
                .document_date
                .map_or(Json::Null, |day| s(day.render())),
            reviewed
                .reverse_on
                .map_or(Json::Null, |day| s(day.render())),
            json(balancing),
            valuation,
            application,
            fx_differences,
            supersedes,
            resolves.map_or(Json::Null, |target| s(format!("{:032x}", target.0))),
            disposition.map_or(Json::Null, s),
            json(proportional),
            timeout.map_or(Json::Null, |timeout| Json::Int(i128::from(timeout))),
            json(lot_disposal),
            json(derivation),
            Json::Arr(other.into_iter().map(s).collect()),
        ];
        Ok((Self(Self::FIELDS.into_iter().zip(values).collect()), lines))
    }
}

/// The amount a balancing entry asked for and the one that moves, when that
/// is settled, as the `reviewed_balancing` shape and as a line of text.
fn balancing(
    planned: &Planned<'_>,
    units: &fa_money::UnitRegistry,
) -> Result<Option<(Json, String)>, Fail> {
    let Some((ordinal, requested)) = fa_journal::limit::balancing_request(planned.proposal)
        .map_err(|error| Fail::Internal(format!("a planned balancing request: {error}")))?
    else {
        return Ok(None);
    };
    let leg = planned
        .proposal
        .legs
        .get(usize::from(ordinal))
        .ok_or_else(|| Fail::Internal("a balancing entry lost its selected leg".into()))?;
    let requested = render_amount(Amount::new(leg.amount.unit, requested), units)?;
    let moved = planned
        .amounts_settled
        .then(|| render_amount(leg.amount, units))
        .transpose()?;
    let line = match &moved {
        Some(moved) => format!("balancing leg {ordinal}: asked for {requested}, moves {moved}"),
        None => format!(
            "balancing leg {ordinal}: asks for {requested}; the account's limit decides, when it posts, how much of that moves"
        ),
    };
    let json = obj(vec![
        ("leg", Json::Int(i128::from(ordinal))),
        ("requested", s(requested)),
        ("moved", moved.map_or(Json::Null, s)),
    ]);
    Ok(Some((json, line)))
}

/// A length of time in the largest unit that divides it.
fn duration(nanoseconds: u64) -> String {
    const SECOND: u64 = 1_000_000_000;
    for (unit, length) in [
        ("day(s)", 86_400 * SECOND),
        ("hour(s)", 3_600 * SECOND),
        ("minute(s)", 60 * SECOND),
        ("second(s)", SECOND),
    ] {
        if nanoseconds >= length && nanoseconds.is_multiple_of(length) {
            return format!("{} {unit}", nanoseconds / length);
        }
    }
    format!("{nanoseconds} nanosecond(s)")
}

/// What the entry carries that this screen names without spelling it out. An
/// approver who needs it reads the plan's own bytes.
fn other_terms(proposal: &EntryPayload) -> Vec<String> {
    use fa_model::entry as tag;
    let mut terms = Vec::new();
    match &proposal.origin {
        EntryOrigin::Intent { .. } | EntryOrigin::Rule { .. } => {}
        EntryOrigin::Migration { .. } => terms.push("a migration source".to_string()),
        EntryOrigin::Control { .. } => terms.push("a control specification".to_string()),
        EntryOrigin::Sweep { .. } => terms.push("a sweep origin".to_string()),
        EntryOrigin::Schedule { .. } => terms.push("a schedule origin".to_string()),
    }
    for (extension, _) in &proposal.extensions {
        let term = match *extension {
            // Shown above, or part of what is.
            tag::BALANCING_EXTENSION
            | tag::AUTO_REVERSE_EXTENSION
            | tag::RULE_INPUTS_EXTENSION
            | tag::PROPORTIONAL_POST_EXTENSION
            | tag::LOT_DISPOSAL_EXTENSION
            | tag::APPLICATION_TERMS_EXTENSION
            | tag::FX_SETTLEMENT_TERMS_EXTENSION => continue,
            tag::ALLOCATION_EXTENSION => "how an allocated amount was divided",
            tag::EVENT_REF_EXTENSION => "the event it records",
            tag::YEAR_END_CLOSE_EXTENSION => "the basis of a year-end close",
            tag::FX_REVALUATION_EXTENSION => "the basis of an FX revaluation",
            tag::CASE_MEMBER_EXTENSION => "its place in a restatement case",
            tag::PRIOR_PERIOD_ERROR_EXTENSION => "a prior-period error assessment",
            tag::EXTERNAL_SUBLEDGER_EXTENSION => "an external subledger's totals",
            tag::RECURRING_OCCURRENCE_EXTENSION => "the recurring schedule it executes",
            tag::OBLIGATION_MATURITY_EXTENSION => "due dates",
            tag::VALUATION_ADJUSTMENT_EXTENSION => "the basis of a valuation adjustment",
            tag::PRIOR_PERIOD_ADJUSTMENT_EXTENSION => "a prior-period adjustment",
            tag::FX_SETTLEMENT_VALUATION_EXTENSION => "the rates of an FX settlement",
            tag::ASSET_CHARGE_EXTENSION => "the asset schedule it charges",
            tag::INTERCOMPANY_PAIRS_EXTENSION => "its intercompany pairs",
            tag::FX_CARRYING_TRANSFER_EXTENSION => "a transfer of carrying value",
            tag::ASSET_DISPOSAL_EXTENSION => "the basis of an asset disposal",
            tag::ASSET_IMPAIRMENT_EXTENSION => "the basis of an asset impairment",
            tag::DOCUMENT_CLAIM_EXTENSION => "a claim on a document number",
            other => {
                terms.push(format!("extension {other}"));
                continue;
            }
        };
        terms.push(term.to_string());
    }
    for (count, what) in [
        (proposal.external_ids.len(), "external id(s)"),
        (proposal.tags.len(), "tag(s)"),
    ] {
        if count > 0 {
            terms.push(format!("{count} {what}"));
        }
    }
    terms
}

/// One thing this reader has to look at before approving.
pub(crate) struct Attention {
    /// The entry's position in the plan, from 0.
    entry: Option<usize>,
    leg: Option<usize>,
    kind: &'static str,
    message: String,
}

impl Attention {
    pub(crate) fn whole_plan(kind: &'static str, message: String) -> Self {
        Self {
            entry: None,
            leg: None,
            kind,
            message,
        }
    }

    fn json(&self) -> Json {
        let position = |at: Option<usize>| at.map_or(Json::Null, |at| Json::Int(at as i128));
        obj(vec![
            ("entry", position(self.entry)),
            ("leg", position(self.leg)),
            ("kind", s(self.kind)),
            ("message", s(&self.message)),
        ])
    }
}

/// The flags of every entry of the plan, shown on this page or not.
/// `own_plan`: the reader owns the whole plan, which is said once instead.
pub(crate) fn attention(
    book: &Book,
    entries: &[ReviewedEntry],
    own_plan: bool,
) -> Result<Vec<Attention>, Fail> {
    let units = &book.context().units;
    let mut out = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let class = entry.class.name().unwrap_or("?");
        let named = format!(
            "entry #{} ({class} {})",
            index + 1,
            entry.effective_date.render()
        );
        for flag in &entry.attention {
            let (leg, kind, message) = match flag {
                ReviewAttention::PreparedByReviewer if own_plan => continue,
                ReviewAttention::PreparedByReviewer => (
                    None,
                    "PreparedByReviewer",
                    format!("{named} was prepared by you: someone else must approve it"),
                ),
                ReviewAttention::BelowEvidenceMinimum { cited, needed } => (
                    None,
                    "BelowEvidenceMinimum",
                    format!(
                        "{named} cites {cited} of the {needed} document(s) its class asks for: at most its preparer's own assertion stands behind it"
                    ),
                ),
                ReviewAttention::AboveCeiling { leg, ceiling } => {
                    let amount = entry
                        .legs
                        .iter()
                        .find(|shown| shown.ordinal == *leg)
                        .map(|shown| render_amount(shown.amount, units))
                        .transpose()?
                        .unwrap_or_default();
                    (
                        Some(*leg),
                        "AboveCeiling",
                        format!(
                            "{named} leg {leg}: {amount} is above your ceiling of {}",
                            render_amount(*ceiling, units)?
                        ),
                    )
                }
                ReviewAttention::UnitWithoutCeiling { leg, unit } => (
                    Some(*leg),
                    "UnitWithoutCeiling",
                    format!(
                        "{named} leg {leg} is in {}, for which your capability has no ceiling, so you cannot approve it",
                        registered_unit_code(*unit, units)?
                    ),
                ),
            };
            out.push(Attention {
                entry: Some(index),
                leg,
                kind,
                message,
            });
        }
    }
    Ok(out)
}

pub(crate) fn attention_json(attention: &[Attention]) -> Json {
    Json::Arr(attention.iter().map(Attention::json).collect())
}

pub(crate) fn attention_lines(attention: &[Attention]) -> Vec<String> {
    let mut lines: Vec<String> = attention
        .iter()
        .take(MAX_ATTENTION_LINES)
        .map(|flag| format!("ATTENTION: {}", flag.message))
        .collect();
    if attention.len() > MAX_ATTENTION_LINES {
        lines.push(format!(
            "ATTENTION: {} more, listed by --json",
            attention.len() - MAX_ATTENTION_LINES
        ));
    }
    lines
}

/// What promoting a draft would do to the balances, or why that is not known.
pub(crate) enum Effects {
    Shown(Vec<DraftDiff>),
    NotShown(String),
    /// Its promotion would be refused, with this refusal code.
    NoLongerApplies(&'static str),
    /// It could not be rehearsed, for the reason with this refusal code.
    NotRehearsed(&'static str),
}

impl Effects {
    fn why_not_shown(&self) -> Option<String> {
        match self {
            Self::Shown(_) => None,
            Self::NotShown(why) => Some(why.clone()),
            Self::NoLongerApplies(code) => Some(format!(
                "the draft no longer applies to today's book ({code})"
            )),
            Self::NotRehearsed(code) => Some(format!(
                "the draft could not be rehearsed ({code}), so it is not known what it would change"
            )),
        }
    }
}

/// The effects of the open draft `name`. A draft that no longer applies to
/// today's book, or that could not be rehearsed, is flagged, never shown as
/// having no effect.
pub(crate) fn effects(
    book: &mut Book,
    capability: &Capability,
    name: &str,
    attention: &mut Vec<Attention>,
) -> Result<Effects, Fail> {
    match book.draft_effects(capability, name)?? {
        DraftEffects::Periods(diffs) => Ok(Effects::Shown(diffs)),
        DraftEffects::NoLongerApplies(refusal) => {
            attention.insert(
                0,
                Attention::whole_plan(
                    "NoLongerApplies",
                    format!(
                        "promoting this draft now would be refused ({}): {}",
                        refusal.code,
                        plain(&refusal.message)
                    ),
                ),
            );
            Ok(Effects::NoLongerApplies(refusal.code))
        }
        DraftEffects::NotRehearsed(refusal) => {
            attention.insert(
                0,
                Attention::whole_plan(
                    "NotRehearsed",
                    format!(
                        "this draft could not be rehearsed ({}): {}",
                        refusal.code,
                        plain(&refusal.message)
                    ),
                ),
            );
            Ok(Effects::NotRehearsed(refusal.code))
        }
    }
}

/// One changed balance as the `draft_diff_row` shape, which `fa close dry-run
/// --draft` prints too.
pub(crate) fn balance_row_json(
    units: &fa_money::UnitRegistry,
    row: &fa::DraftDiffRow,
) -> Result<Json, Fail> {
    let money =
        |mantissa: i128| render_amount(Amount::new(UnitId(row.unit_id), mantissa), units).map(s);
    Ok(obj(vec![
        ("account", s(format!("{:032x}", row.account.0))),
        ("code", s(&row.code)),
        ("name", s(&row.name)),
        ("unit_id", Json::Int(i128::from(row.unit_id))),
        ("trunk_debits", money(row.trunk_debits)?),
        ("trunk_credits", money(row.trunk_credits)?),
        ("draft_debits", money(row.draft_debits)?),
        ("draft_credits", money(row.draft_credits)?),
        ("delta", money(row.delta)?),
        ("trunk_debits_pending", money(row.trunk_debits_pending)?),
        ("trunk_credits_pending", money(row.trunk_credits_pending)?),
        ("draft_debits_pending", money(row.draft_debits_pending)?),
        ("draft_credits_pending", money(row.draft_credits_pending)?),
        ("pending_delta", money(row.pending_delta)?),
    ]))
}

/// The `effects` and `effects_not_shown` fields: exactly one of them is null.
pub(crate) fn effects_fields(
    book: &Book,
    effects: &Effects,
) -> Result<[(&'static str, Json); 2], Fail> {
    Ok(match effects {
        Effects::NotShown(_) | Effects::NoLongerApplies(_) | Effects::NotRehearsed(_) => [
            ("effects", Json::Null),
            (
                "effects_not_shown",
                effects.why_not_shown().map_or(Json::Null, s),
            ),
        ],
        Effects::Shown(diffs) => {
            let mut periods = Vec::with_capacity(diffs.len());
            for diff in diffs {
                let units = units_at_known_at(book, diff.source_known_at);
                let rows = diff
                    .rows
                    .iter()
                    .map(|row| balance_row_json(&units, row))
                    .collect::<Result<Vec<_>, Fail>>()?;
                periods.push(obj(vec![
                    ("period", s(&diff.period)),
                    ("rows", Json::Arr(rows)),
                ]));
            }
            [
                ("effects", Json::Arr(periods)),
                ("effects_not_shown", Json::Null),
            ]
        }
    })
}

pub(crate) fn effects_lines(book: &Book, effects: &Effects) -> Result<Vec<String>, Fail> {
    let Effects::Shown(diffs) = effects else {
        let why = effects.why_not_shown().unwrap_or_default();
        return Ok(vec![format!("Effect on balances: not shown, {why}")]);
    };
    if diffs.is_empty() {
        return Ok(Vec::new());
    }
    let mut lines = vec![
        "Effect on closing balances (debits less credits), if promoted now, in the periods it posts into; later periods carry it forward:"
            .to_string(),
    ];
    for diff in diffs {
        let units = units_at_known_at(book, diff.source_known_at);
        for row in &diff.rows {
            let net = |debits: i128, credits: i128| {
                let mantissa = debits.checked_sub(credits).ok_or_else(|| {
                    Fail::Internal(format!("the balance of account {} exceeds i128", row.code))
                })?;
                render_amount(Amount::new(UnitId(row.unit_id), mantissa), &units)
            };
            let named = format!("  {}  {}", diff.period, account(&row.code, &row.name));
            let posted = (
                (row.trunk_debits, row.trunk_credits),
                (row.draft_debits, row.draft_credits),
            );
            if posted.0 != posted.1 {
                lines.push(format!(
                    "{named}  before={}  change={}  after={}",
                    net(posted.0.0, posted.0.1)?,
                    net(row.delta, 0)?,
                    net(posted.1.0, posted.1.1)?
                ));
            }
            let pending = (
                (row.trunk_debits_pending, row.trunk_credits_pending),
                (row.draft_debits_pending, row.draft_credits_pending),
            );
            if pending.0 != pending.1 {
                lines.push(format!(
                    "{named}  reserved: before={}  change={}  after={}",
                    net(pending.0.0, pending.0.1)?,
                    net(row.pending_delta, 0)?,
                    net(pending.1.0, pending.1.1)?
                ));
            }
        }
        if diff.rows.is_empty() {
            lines.push(format!("  {}  no balance changes", diff.period));
        }
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::{account, command, duration, plain};

    #[test]
    fn invisible_and_direction_changing_characters_are_spelled_out() {
        for (text, printed) in [
            ("Rent 4B", "Rent 4B"),
            ("Café “Zürich”", "Café “Zürich”"),
            ("a \"quoted\" word", "a \"quoted\" word"),
            ("over\u{202e}ride", "over\\u{202e}ride"),
            ("zero\u{200b}width", "zero\\u{200b}width"),
            ("no\u{a0}break", "no\\u{a0}break"),
            ("up\u{1b}[1A\nnext", "up\\u{1b}[1A\\nnext"),
            ("\\u{202e}", "\\\\u{202e}"),
        ] {
            assert_eq!(plain(text), printed);
        }
        assert_eq!(
            account("6100", "Rent)  9.00 USD"),
            "6100 \"Rent)  9.00 USD\""
        );
        assert_eq!(account("61 00", "Rent"), "\"61 00\" \"Rent\"");
        assert_eq!(account("6100", ""), "6100");
    }

    #[test]
    fn a_command_never_repeats_a_name_that_cannot_be_copied_from_the_screen() {
        assert_eq!(command("draft show", "rent", ""), "fa draft show rent");
        assert_eq!(
            command("draft show", "-x", "--all"),
            "fa draft show --all -- -x"
        );
        assert_eq!(
            command("draft show", "back\\slash", ""),
            "fa draft show 'back\\slash'"
        );
        assert_eq!(
            command("draft show", "re\u{200b}nt", "--all"),
            "fa draft show --all <name>"
        );
    }

    #[test]
    fn a_duration_is_named_in_the_largest_unit_that_divides_it() {
        for (nanoseconds, said) in [
            (172_800_000_000_000, "2 day(s)"),
            (5_400_000_000_000, "90 minute(s)"),
            (5_000_000_000, "5 second(s)"),
            (1_500_000_000, "1500000000 nanosecond(s)"),
            (0, "0 nanosecond(s)"),
        ] {
            assert_eq!(duration(nanoseconds), said);
        }
    }
}
