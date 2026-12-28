//! Host orchestration for independently pinned native member books.
//!
//! The retained native folds are loaded under each book's ordinary lease and
//! current read authority. The shared facade owns accounting and mapping law;
//! this module accepts no caller-provided balances or attestations.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use fa::consolidation::native_multi_book::{
    NativeConsolidationMember, NativeConsolidationSelection, NativeCurrentRateSelection,
    NativeEliminationJournal, NativeGroupSelection, NativeIntercompanySelection,
    NativeMultiBookConsolidation, NativeOwnershipSelection, NativeReportingJournal,
};
use fa::{Book, BookKeys, Entropy};
use fa_journal::{Refusal, exit};
use fa_model::{EntryRef, Id128, Oid};
use fa_money::UnitId;
use fa_policy::Capability;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::authority::{MemberAccess, MemberGrant};
use crate::cli::{
    Ctx, Fail, Files, admit_whole_book_read, known_at_selection, parse_json, parse_vid, usage,
    write_new_output_file,
};
use crate::json::Json;
use crate::lease::{Lease, LeaseError};

mod certification;
mod review;

use certification::RangeMonthJournals;

const HELP: &str = "fa consolidate --period FY2026-P03 | --for FY2026-P01..FY2026-P12 [--compare FY2025-P01..FY2025-P12] --input members.json [--as-known-at <group-seq|RFC3339>] [--functional] [--eliminations preview|retain|D:<oid>] [--review-out <new-file> | --review <file> --digest <review_digest>] [--certify --dry-run | --certify --approval <vid> [--certificate-out <file>] | --certificate <file>] --book <group-dir> --json; each member names entity, book, period, known_at (positive sequence or RFC3339 instant; omit to inherit an explicit group instant), positive mapping_version and accounts mapping local codes to group codes; optional group ownership [{parent, subsidiary, investment_account}] binds every active OWNS edge to a group investment account without supplying stakes; optional intercompany selects exact reciprocal entry/digest/leg and counterparty book/entry/digest/leg endpoints without supplying amounts; foreign members also name translation {cta_account, closing_rate, average_rate, historical_rates} using retained Rate OIDs; optional history contains prior {period, known_at, members, ownership?} manifests in contiguous chronological order; optional supersedes {known_at, members, ownership?, run_digest} replays the original current-period run for a correction; a range (--for) reads the sum of its months, each the run of its history period or of the current period, and takes none of the review, journal or export options; a range of two or more months is certified from its months' certificates with --month-certificates <months.json> and the same certificate options; book paths resolve against the command working directory";
pub(super) const RANGE_CERTIFY_HELP: &str = "fa consolidate --for <first>..<last> --input members.json --month-certificates months.json [--certify --dry-run | --certify --approval <vid> [--certificate-out <file>] | --certificate <file>] --book <group-dir> --json; months.json is [{\"period\":\"<month>\",\"certificate\":\"<file>\"}, ...] with the certificate of every month of the range (fa consolidate --period <month> ... --certify --approval <vid> --certificate-out <file>)";
const MAX_MEMBERS: usize = 1024;
const MAX_HISTORY: usize = 120;
const MAX_HISTORICAL_RATES: usize = 65_536;
const MAX_INTERCOMPANY_PAIRS: usize = 4096;
// Match the standalone fa-verify CLI's single-input limit without linking it.
const MAX_OFFLINE_BYTES: usize = 64 * 1024 * 1024;

struct TranslationSpec {
    cta_account: String,
    closing_rate: Oid,
    average_rate: Oid,
    historical_rates: Vec<Oid>,
}

#[derive(Clone, Copy)]
enum Cutoff {
    Sequence(CommitSeq),
    Instant(u64),
    Observed {
        requested: u64,
        frontier: CommitSeq,
        expected: CommitSeq,
    },
}

impl Cutoff {
    fn parse(value: &Json, inherited_instant: Option<u64>) -> Result<Self, Fail> {
        match value.get("known_at") {
            Some(Json::Int(_)) => Ok(Self::Sequence(CommitSeq(positive_u64(value, "known_at")?))),
            Some(Json::Str(raw)) => fa_time::UtcInstant::parse(raw)
                .map(|instant| Self::Instant(instant.unix_ns()))
                .map_err(|error| usage(format!("known_at requires a positive sequence or an RFC3339 instant: {error}"), HELP)),
            None => inherited_instant.map(Self::Instant).ok_or_else(|| usage("known_at requires an explicit positive sequence or RFC3339 instant unless the group selects an instant", HELP)),
            _ => Err(usage("known_at must be a positive sequence or an RFC3339 instant", HELP)),
        }
    }

    fn instant(self) -> Option<u64> {
        match self {
            Self::Instant(ns) | Self::Observed { requested: ns, .. } => Some(ns),
            Self::Sequence(_) => None,
        }
    }

    fn resolve(
        self,
        book: &Book,
        capability: &Capability,
        original_head: Option<CommitSeq>,
    ) -> Result<(CommitSeq, Option<fa::InstantSelection>), Fail> {
        let (requested, frontier, expected) = match self {
            Self::Sequence(seq) if original_head.is_some_and(|head| seq > head) => {
                return Err(usage(
                    "known_at is beyond the book head at the start of the read",
                    HELP,
                ));
            }
            Self::Sequence(seq) => return Ok((seq, None)),
            Self::Instant(ns) => (ns, original_head, None),
            Self::Observed {
                requested,
                frontier,
                expected,
            } => (requested, Some(frontier), Some(expected)),
        };
        let time = book
            .read_scope(capability.holder(), capability)??
            .resolve_known_at_instant_at(requested, frontier)??;
        let resolved = CommitSeq(time.resolution.resolved_seq);
        if expected.is_some_and(|pin| pin != resolved) {
            return Err(review::mismatch(
                "the retained clock observations resolve to a different sequence",
            ));
        }
        Ok((resolved, Some(time)))
    }
}

struct MemberSpec {
    entity: String,
    directory: String,
    period: String,
    known_at: Cutoff,
    mapping_version: u64,
    accounts: Vec<(String, String)>,
    expected_book: Option<Id128>,
    translation: Option<TranslationSpec>,
    intercompany: Vec<NativeIntercompanySelection>,
}

struct HistoricalPeriod {
    period: String,
    known_at: Cutoff,
    members: Vec<MemberSpec>,
    selection: NativeGroupSelection,
}

struct Input {
    members: Vec<MemberSpec>,
    history: Vec<HistoricalPeriod>,
    selection: NativeGroupSelection,
    supersedes: Option<(HistoricalPeriod, Oid)>,
}

/// Independent pins for the native group computation. These bind the
/// reporting book and the source population, including retained evidence.
struct ExpectedRun {
    run: Oid,
    input: Option<Oid>,
}

impl ExpectedRun {
    fn parse(args: &Args) -> Result<Option<Self>, Fail> {
        const FIX: &str = "pass --expect-run <run_digest> and optionally --expect-input <input_digest> from the original consolidation_run";
        let pin = |flag| {
            args.flag(flag)
                .map(|value| {
                    crate::cli::parse_digest(value, flag)
                        .map(Oid)
                        .map_err(|_| usage(format!("{flag} requires 64 hex digits"), FIX))
                })
                .transpose()
        };
        let input = pin("--expect-input")?;
        match pin("--expect-run")? {
            Some(run) => Ok(Some(Self { run, input })),
            None if input.is_some() => Err(usage("--expect-input requires --expect-run", FIX)),
            None => Ok(None),
        }
    }

    fn check(&self, report: &NativeMultiBookConsolidation) -> Result<(), Fail> {
        if self.run == report.run_digest && self.input.is_none_or(|pin| pin == report.input_digest)
        {
            return Ok(());
        }
        let digest = |oid: Oid| crate::json::s(crate::cli::hex(&oid.0));
        Err(Fail::Verification {
            message: "native consolidation differs from the independently supplied digest".into(),
            detail: crate::json::obj(vec![
                ("expected_run_digest",digest(self.run)),
                ("run_digest",digest(report.run_digest)),
                ("expected_input_digest",self.input.map_or(Json::Null,digest)),
                ("input_digest",digest(report.input_digest)),
            ]),
            cite: Some("FA-INV-13".into()),
            fix: Some("check the original group and member sequences, account mappings, ownership, rate documents and history against the saved report".into()),
        })
    }
}

#[derive(Clone, Copy)]
enum JournalAction {
    Preview,
    Retain,
    Verify(Oid),
}

impl JournalAction {
    fn parse(value: &str) -> Result<Self, Fail> {
        match value {
            "preview" => Ok(Self::Preview),
            "retain" => Ok(Self::Retain),
            oid => Ok(Self::Verify(Oid(crate::document::hex32(
                oid,
                "--eliminations requires preview, retain or a reviewed Workpaper OID",
            )?))),
        }
    }
}

pub(super) struct JournalView {
    pub journal: NativeEliminationJournal,
    pub reporting: NativeReportingJournal,
    pub receipt: Option<fa_journal::DocumentAdded>,
    pub review: Option<(Oid, fa::consolidation::native_multi_book::EliminationReview)>,
}

impl JournalView {
    fn execute(
        book: &mut Book,
        capability: &Capability,
        action: JournalAction,
        current: &NativeMultiBookConsolidation,
        previous: Option<&NativeMultiBookConsolidation>,
    ) -> Result<Self, Fail> {
        let (journal, reporting) = current.movement_journals(previous)??;
        let (receipt, review) = match action {
            JournalAction::Preview => (None, None),
            JournalAction::Retain => (
                Some(book.retain_elimination_journal(capability, &journal)??),
                None,
            ),
            JournalAction::Verify(oid) => (
                None,
                Some((
                    oid,
                    book.verify_elimination_journal(capability, &journal, oid)??,
                )),
            ),
        };
        Ok(Self {
            journal,
            reporting,
            receipt,
            review,
        })
    }
}

struct MemberReader<'a> {
    args: &'a Args,
    request: Option<[u8; 32]>,
    heads: &'a mut BTreeMap<Id128, CommitSeq>,
    lease_name: &'a str,
    principal: VId,
    capability: &'a Capability,
    extra_ops: &'a [fa_policy::Op],
    reporting_unit: UnitId,
    previous: Option<&'a NativeMultiBookConsolidation>,
}

fn member_denied() -> Fail {
    Refusal::new(
        fa_journal::refusal::code::CAPABILITY,
        exit::SAFETY,
        "native multi-book consolidation requires an authorized reader for every member",
        "plan §14.2 (a group capability grants no authority over other books)",
        "use the configured group reader and an inline manifest with the registered entity and book IDs, or run directly on the unbound host",
    ).into()
}

pub(super) fn admit_request(ctx: &Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if ctx.authority().is_none() && !ctx.routed_through_daemon() {
        return Ok(());
    }
    // Even a configured reader can never supply a path, retain eliminations,
    // consume an approval or export bytes through this route.
    if ctx.routed_through_daemon()
        && ctx.authority().is_some_and(|a| a.member_access.is_some())
        && args.flag_all("--input") == ["-"]
        && [
            "--output",
            "--review-out",
            "--review",
            "--digest",
            "--eliminations",
            "--approval",
            "--certificate",
            "--certificate-out",
            "--month-certificates",
        ]
        .iter()
        .all(|flag| args.flag(flag).is_none())
        && !args.switch("--include-plan")
        && !args.switch("--include-sources")
        && !args.switch("--include-group")
        && !args.switch("--certify")
        && !args.switch("--dry-run")
    {
        return Ok(());
    }
    Err(member_denied())
}

fn options(args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 1
        || args.flag_all("--input").len() != 1
        || args.flag_all("--period").len() + args.flag_all("--for").len() != 1
    {
        return Err(usage(
            "multi-book consolidation requires one --input and one --period (a month) or --for (a range of months)",
            HELP,
        ));
    }
    if let Some(raw) = args.flag("--period")
        && super::names_a_range(raw)
    {
        return Err(usage(
            format!("--period names one month, and {raw} is a fiscal year, quarter or range"),
            format!("fa consolidate --for {raw} --input members.json --book <group-dir> --json"),
        ));
    }
    if args.flag("--compare").is_some() && args.flag("--for").is_none() {
        return Err(usage("--compare goes with --for", HELP));
    }
    // fa-zynl: a range reads the sum of its months; reviews, journals and
    // exports are each one month's. fa-bfrg: a range is certified from the
    // certificates of its months, which --month-certificates lists.
    if let Some(range) = args.flag("--for") {
        let flag = [
            "--output",
            "--review-out",
            "--review",
            "--digest",
            "--eliminations",
            "--expect-run",
            "--expect-input",
        ]
        .into_iter()
        .find(|flag| args.flag(flag).is_some())
        .or_else(|| {
            ["--include-plan", "--include-sources", "--include-group"]
                .into_iter()
                .find(|switch| args.switch(switch))
        });
        if let Some(flag) = flag {
            return Err(usage(
                format!("{flag} takes one month of member books, and --for names a range"),
                format!(
                    "fa consolidate --period <month> --input members.json {flag} ... --book <group-dir>; a range (--for) is read without it"
                ),
            ));
        }
        let certifying = ["--certificate", "--certificate-out", "--approval"]
            .into_iter()
            .find(|flag| args.flag(flag).is_some())
            .or_else(|| {
                ["--certify", "--dry-run"]
                    .into_iter()
                    .find(|switch| args.switch(switch))
            });
        match (certifying, args.flag("--month-certificates")) {
            (Some(flag), None) => {
                return Err(usage(
                    format!(
                        "{flag} with --for certifies the range from the certificates of its months, and --month-certificates names none"
                    ),
                    format!(
                        "fa consolidate --for {range} --input members.json --month-certificates <months.json> --certify --dry-run --book <group-dir> --json, where months.json is [{{\"period\":\"<month>\",\"certificate\":\"<file>\"}}, ...] with every month of the range"
                    ),
                ));
            }
            (None, Some(_)) => {
                return Err(usage(
                    "--month-certificates goes with a range certificate operation",
                    RANGE_CERTIFY_HELP,
                ));
            }
            (Some(_), Some(_)) if args.flag("--compare").is_some() => {
                return Err(usage(
                    "a range certificate covers one range, and --compare adds a column",
                    format!(
                        "certify each range on its own: fa consolidate --for {range} --input members.json --month-certificates <months.json> --certify --dry-run --book <group-dir> --json"
                    ),
                ));
            }
            _ => {}
        }
    } else if args.flag("--month-certificates").is_some() {
        return Err(usage(
            "--month-certificates lists the certificates of a range's months and goes with --for",
            RANGE_CERTIFY_HELP,
        ));
    }
    if args.switch("--include-sources") && args.flag("--output").is_none() {
        return Err(usage(
            "--include-sources requires --output and discloses member charts, balances, ownership and the FX plan",
            "use --output translated.bin --include-sources only for an authorized recipient",
        ));
    }
    if args.switch("--include-plan") && args.flag("--output").is_none() {
        return Err(usage(
            "--include-plan requires --output and discloses rate terms, sources and opening balances",
            "use --output translated.bin --include-plan only for an authorized recipient",
        ));
    }
    if args.switch("--include-group") && args.flag("--output").is_none() {
        return Err(usage(
            "--include-group requires --output and discloses the group's members, ownership and chart",
            "use --output translated.bin --include-group so fa-verify multi-book --expect-group-run can tie the run to a month's group certificate",
        ));
    }
    if matches!(args.flag("--output"), Some("" | "-")) {
        return Err(usage(
            "--output requires a new file for the translated run",
            "use --output translated.bin and check the file with fa-verify multi-book",
        ));
    }
    if args
        .flag("--branch")
        .is_some_and(|branch| branch != "trunk")
    {
        return Err(usage(
            "native member books and the consolidation book must select trunk",
            HELP,
        ));
    }
    for (flag, values) in &args.flags {
        if ![
            "--input",
            "--expect-run",
            "--expect-input",
            "--output",
            "--review-out",
            "--review",
            "--digest",
            "--eliminations",
            "--certificate",
            "--certificate-out",
            "--approval",
            "--month-certificates",
            "--period",
            "--for",
            "--compare",
            "--as-known-at",
            "--known-at",
            "--branch",
            "--book",
            "--keys",
            "--as",
            "--grant",
            "--via",
            "--format",
        ]
        .contains(&flag.as_str())
        {
            return Err(usage(
                format!("{flag} is not used by native multi-book consolidation"),
                HELP,
            ));
        }
        if flag != "--grant" && values.len() != 1 {
            return Err(usage(format!("{flag} may be supplied only once"), HELP));
        }
    }
    for switch in &args.switches {
        if ![
            "--json",
            "--functional",
            "--no-color",
            "--include-plan",
            "--include-sources",
            "--include-group",
            "--certify",
            "--dry-run",
        ]
        .contains(&switch.as_str())
        {
            return Err(usage(
                format!("{switch} is not used by native multi-book consolidation"),
                HELP,
            ));
        }
    }
    Ok(())
}

fn fields<'a>(value: &'a Json, allowed: &[&str], what: &str) -> Result<&'a [(String, Json)], Fail> {
    let Json::Obj(fields) = value else {
        return Err(usage(format!("{what} must be a JSON object"), HELP));
    };
    let mut seen = BTreeSet::new();
    for (key, _) in fields {
        if !allowed.contains(&key.as_str()) || !seen.insert(key.as_str()) {
            return Err(usage(
                format!("{what} contains an unknown or duplicate field {key}"),
                HELP,
            ));
        }
    }
    Ok(fields)
}

fn text<'a>(value: &'a Json, field: &str) -> Result<&'a str, Fail> {
    value
        .get(field)
        .and_then(Json::as_str)
        .filter(|value| !value.trim().is_empty() && !value.contains('\0'))
        .ok_or_else(|| usage(format!("member {field} must be a nonempty string"), HELP))
}

fn positive_u64(value: &Json, field: &str) -> Result<u64, Fail> {
    let Some(Json::Int(number)) = value.get(field) else {
        return Err(usage(
            format!("member {field} must be an explicit positive integer"),
            HELP,
        ));
    };
    u64::try_from(*number)
        .ok()
        .filter(|number| *number > 0)
        .ok_or_else(|| {
            usage(
                format!("member {field} must be a positive integer fitting u64"),
                HELP,
            )
        })
}

fn translation(value: &Json) -> Result<TranslationSpec, Fail> {
    fields(
        value,
        &[
            "cta_account",
            "closing_rate",
            "average_rate",
            "historical_rates",
        ],
        "member translation",
    )?;
    let cta_account = text(value, "cta_account")?;
    if cta_account.trim() != cta_account {
        return Err(usage(
            "translation cta_account cannot contain surrounding whitespace",
            HELP,
        ));
    }
    let closing_rate = Oid(crate::document::hex32(
        text(value, "closing_rate")?,
        "translation closing_rate",
    )?);
    let average_rate = Oid(crate::document::hex32(
        text(value, "average_rate")?,
        "translation average_rate",
    )?);
    let Some(Json::Arr(rates)) = value.get("historical_rates") else {
        return Err(usage(
            "translation historical_rates must be an array of retained Rate OIDs",
            HELP,
        ));
    };
    if rates.len() > MAX_HISTORICAL_RATES {
        return Err(usage(
            "translation historical_rates exceeds 65536 documents",
            HELP,
        ));
    }
    let mut historical_rates = BTreeSet::new();
    for rate in rates {
        let Some(rate) = rate.as_str() else {
            return Err(usage("historical Rate OIDs must be strings", HELP));
        };
        let oid = Oid(crate::document::hex32(
            rate,
            "translation historical_rates",
        )?);
        if !historical_rates.insert(oid) {
            return Err(usage(
                "translation historical_rates contains a duplicate document",
                HELP,
            ));
        }
    }
    Ok(TranslationSpec {
        cta_account: cta_account.to_string(),
        closing_rate,
        average_rate,
        historical_rates: historical_rates.into_iter().collect(),
    })
}

fn selected_entry(value: &Json, entry: &str, digest: &str) -> Result<EntryRef, Fail> {
    let raw = text(value, entry)?;
    let raw = raw.strip_prefix("E:").unwrap_or(raw);
    if raw.len() != 32 || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(usage(
            format!("intercompany {entry} must be a 32-hex entry identity"),
            HELP,
        ));
    }
    let digest_text = text(value, digest)?;
    if digest_text.len() != 64 || !digest_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(usage(
            format!("intercompany {digest} must be a 64-hex entry digest"),
            HELP,
        ));
    }
    Ok(EntryRef {
        vid: parse_vid(raw, entry)?,
        entry_digest: crate::document::hex32(digest_text, digest)?,
    })
}

fn selected_leg(value: &Json, field: &str) -> Result<u16, Fail> {
    let Some(Json::Int(ordinal)) = value.get(field) else {
        return Err(usage(
            format!("intercompany {field} must be a zero-based integer leg ordinal"),
            HELP,
        ));
    };
    u16::try_from(*ordinal).map_err(|_| {
        usage(
            format!("intercompany {field} must fit an unsigned 16-bit leg ordinal"),
            HELP,
        )
    })
}

fn intercompany(value: &Json) -> Result<Vec<NativeIntercompanySelection>, Fail> {
    let Json::Arr(pairs) = value else {
        return Err(usage(
            "member intercompany must be an array of reciprocal source selections",
            HELP,
        ));
    };
    if pairs.len() > MAX_INTERCOMPANY_PAIRS {
        return Err(usage("member intercompany exceeds 4096 pairs", HELP));
    }
    let mut keys = BTreeSet::new();
    let mut roots = BTreeSet::new();
    let mut selections = Vec::with_capacity(pairs.len());
    for pair in pairs {
        fields(
            pair,
            &[
                "pair_key",
                "entry",
                "entry_digest",
                "leg",
                "counterparty_book_id",
                "counterparty_entry",
                "counterparty_entry_digest",
                "counterparty_leg",
            ],
            "intercompany source selection",
        )?;
        let pair_key = text(pair, "pair_key")?;
        if pair_key.trim() != pair_key
            || pair_key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES
            || !keys.insert(pair_key.to_string())
        {
            return Err(usage(
                "intercompany pair keys must be unique, bounded and without surrounding whitespace",
                HELP,
            ));
        }
        let entry = selected_entry(pair, "entry", "entry_digest")?;
        let leg_ordinal = selected_leg(pair, "leg")?;
        if !roots.insert((entry.vid, leg_ordinal)) {
            return Err(usage(
                "an intercompany source entry/leg may be selected only once",
                HELP,
            ));
        }
        selections.push(NativeIntercompanySelection {
            pair_key: pair_key.to_string(),
            entry,
            leg_ordinal,
            counterparty_book: super::parse_id128_hex(
                text(pair, "counterparty_book_id")?,
                "counterparty_book_id",
            )?,
            counterparty_entry: selected_entry(
                pair,
                "counterparty_entry",
                "counterparty_entry_digest",
            )?,
            counterparty_leg_ordinal: selected_leg(pair, "counterparty_leg")?,
        });
    }
    selections.sort_by(|left, right| left.pair_key.cmp(&right.pair_key));
    Ok(selections)
}

fn parse_members(value: &Json, group_instant: Option<u64>) -> Result<Vec<MemberSpec>, Fail> {
    let Some(Json::Arr(members)) = value.get("members") else {
        return Err(usage("multi-book input requires a members array", HELP));
    };
    if !(2..=MAX_MEMBERS).contains(&members.len()) {
        return Err(usage(
            "multi-book input requires 2 through 1024 members",
            HELP,
        ));
    }
    let mut entities = BTreeSet::new();
    let mut specs = Vec::with_capacity(members.len());
    for member in members {
        fields(
            member,
            &[
                "entity",
                "book",
                "period",
                "known_at",
                "mapping_version",
                "accounts",
                "book_id",
                "translation",
                "intercompany",
            ],
            "member",
        )?;
        let entity = text(member, "entity")?.to_string();
        if !entities.insert(entity.clone()) {
            return Err(usage(format!("duplicate group entity {entity}"), HELP));
        }
        let directory = text(member, "book")?.to_string();
        let period = text(member, "period")?.to_string();
        let known_at = Cutoff::parse(member, group_instant)?;
        let mapping_version = positive_u64(member, "mapping_version")?;
        let Some(Json::Obj(mapping)) = member.get("accounts") else {
            return Err(usage(
                "member accounts must map source account codes to group account codes",
                HELP,
            ));
        };
        let mut sources = BTreeSet::new();
        let mut accounts = Vec::with_capacity(mapping.len());
        for (source, destination) in mapping {
            let Some(destination) = destination.as_str() else {
                return Err(usage("mapped group account codes must be strings", HELP));
            };
            if source.is_empty()
                || source.trim() != source
                || destination.is_empty()
                || destination.trim() != destination
                || !sources.insert(source.as_str())
            {
                return Err(usage(
                    "account mappings require unique, nonempty source codes and nonempty group codes without surrounding whitespace",
                    HELP,
                ));
            }
            accounts.push((source.clone(), destination.to_string()));
        }
        accounts.sort();
        let expected_book = member
            .get("book_id")
            .map(|value| {
                let Some(raw) = value.as_str() else {
                    return Err(usage(
                        "member book_id must be a 32-character hex string",
                        HELP,
                    ));
                };
                super::parse_id128_hex(raw, "member book_id")
            })
            .transpose()?;
        specs.push(MemberSpec {
            entity,
            directory,
            period,
            known_at,
            mapping_version,
            accounts,
            expected_book,
            translation: member.get("translation").map(translation).transpose()?,
            intercompany: member
                .get("intercompany")
                .map(intercompany)
                .transpose()?
                .unwrap_or_default(),
        });
    }
    Ok(specs)
}

fn group_selection(value: &Json) -> Result<NativeGroupSelection, Fail> {
    let Some(ownership) = value.get("ownership") else {
        return Ok(NativeGroupSelection::default());
    };
    let Json::Arr(bindings) = ownership else {
        return Err(usage(
            "group ownership must be an array of investment bindings",
            HELP,
        ));
    };
    if bindings.len() > MAX_MEMBERS {
        return Err(usage(
            "group ownership supports at most 1024 bindings",
            HELP,
        ));
    }
    let mut seen = BTreeSet::new();
    let mut ownership = Vec::with_capacity(bindings.len());
    for binding in bindings {
        fields(
            binding,
            &["parent", "subsidiary", "investment_account"],
            "group ownership binding",
        )?;
        let parent = text(binding, "parent")?;
        let subsidiary = text(binding, "subsidiary")?;
        let investment_account = text(binding, "investment_account")?;
        if [parent, subsidiary, investment_account]
            .iter()
            .any(|code| code.trim() != *code)
        {
            return Err(usage(
                "ownership codes cannot contain surrounding whitespace",
                HELP,
            ));
        }
        if !seen.insert((parent, subsidiary)) {
            return Err(usage("duplicate group ownership binding", HELP));
        }
        ownership.push(NativeOwnershipSelection {
            parent: parent.to_string(),
            subsidiary: subsidiary.to_string(),
            investment_account: investment_account.to_string(),
        });
    }
    Ok(NativeGroupSelection {
        ownership: Some(ownership),
        export_translation: false,
        export_sources: false,
    })
}

fn parse(
    value: &Json,
    group_instant: Option<u64>,
    period: &str,
    journal: bool,
) -> Result<Input, Fail> {
    fields(
        value,
        &["members", "history", "ownership", "supersedes"],
        "multi-book input",
    )?;
    let members = parse_members(value, group_instant)?;
    let selection = group_selection(value)?;
    let supersedes = if let Some(prior) = value.get("supersedes") {
        if !journal {
            return Err(usage(
                "supersedes requires --eliminations preview, retain or a Workpaper OID",
                HELP,
            ));
        }
        fields(
            prior,
            &["known_at", "members", "ownership", "run_digest"],
            "superseded group run",
        )?;
        let known_at = Cutoff::parse(prior, None)?;
        let digest = text(prior, "run_digest")?;
        if digest.len() != 64 {
            return Err(usage(
                "supersedes requires the original 64-hex run_digest",
                HELP,
            ));
        }
        Some((
            HistoricalPeriod {
                period: period.to_string(),
                known_at,
                members: parse_members(prior, known_at.instant())?,
                selection: group_selection(prior)?,
            },
            Oid(crate::document::hex32(digest, "superseded run_digest")?),
        ))
    } else {
        None
    };
    let mut history = Vec::new();
    if let Some(prior) = value.get("history") {
        let Json::Arr(prior) = prior else {
            return Err(usage(
                "multi-book history must be an array of prior period manifests",
                HELP,
            ));
        };
        if prior.len() > MAX_HISTORY {
            return Err(usage(
                "multi-book history supports at most 120 prior periods per run",
                HELP,
            ));
        }
        let mut periods = BTreeSet::new();
        for prior in prior {
            fields(
                prior,
                &["period", "known_at", "members", "ownership"],
                "historical group period",
            )?;
            let period = text(prior, "period")?.to_string();
            if !periods.insert(period.clone()) {
                return Err(usage(
                    "multi-book history contains a duplicate group period",
                    HELP,
                ));
            }
            let known_at = Cutoff::parse(prior, None)?;
            history.push(HistoricalPeriod {
                period,
                known_at,
                members: parse_members(prior, known_at.instant())?,
                selection: group_selection(prior)?,
            });
        }
    }
    Ok(Input {
        members,
        history,
        selection,
        supersedes,
    })
}

fn canonical(path: &Path) -> Result<PathBuf, Fail> {
    path.canonicalize().map_err(|error| {
        Fail::Environment(format!(
            "cannot resolve native member book directory {}: {error}",
            path.display()
        ))
    })
}

enum MemberLocation<'a> {
    Host(PathBuf),
    Issued(&'a MemberGrant),
}

fn directories<'a>(
    files: &Files,
    group_directory: &Path,
    group_id: Id128,
    specs: &[MemberSpec],
    access: Option<&'a MemberAccess>,
) -> Result<Vec<MemberLocation<'a>>, Fail> {
    if let Some(access) = access {
        // As in a saved review, the book field is an identity. Never pass
        // any part of the caller's value to a filesystem operation.
        return specs
            .iter()
            .map(|spec| {
                let grant = access
                    .resolve(&spec.entity, &spec.directory)
                    .ok_or_else(member_denied)?;
                if grant.id == group_id || spec.expected_book.is_some_and(|id| id != grant.id) {
                    return Err(member_denied());
                }
                Ok(MemberLocation::Issued(grant))
            })
            .collect();
    }
    let mut paths = BTreeSet::from([canonical(group_directory)?]);
    let mut identities = BTreeSet::from([group_id]);
    let mut result = Vec::with_capacity(specs.len());
    for spec in specs {
        if let Some(expected) = spec.expected_book
            && !identities.insert(expected)
        {
            return Err(usage(
                "member book_id values must be distinct from one another and the group book",
                HELP,
            ));
        }
        let directory = files.resolve(&spec.directory);
        if !Lease::is_book_dir(&directory) {
            return Err(Fail::Environment(format!(
                "member {} is not a FrankenAccounting book directory: {}",
                spec.entity,
                directory.display()
            )));
        }
        let directory = canonical(&directory)?;
        if !paths.insert(directory.clone()) {
            return Err(usage(
                "member directories must be distinct from one another and the group book",
                HELP,
            ));
        }
        result.push(MemberLocation::Host(directory));
    }
    Ok(result)
}

fn source(
    location: &MemberLocation<'_>,
    spec: &MemberSpec,
    reader: &mut MemberReader<'_>,
    seen: &mut BTreeSet<Id128>,
    member_times: &mut BTreeMap<Id128, fa::InstantSelection>,
) -> Result<NativeConsolidationMember, Fail> {
    // Read/whole-book authority is checked before any member file. A live
    // writer is a conflict, including when a member's key file is unreadable.
    let (directory, capability) = match location {
        MemberLocation::Host(path) => (path.as_path(), reader.capability),
        MemberLocation::Issued(grant) => (grant.directory.as_path(), &grant.capability),
    };
    fa_policy::require(
        capability,
        fa_policy::Op::Read,
        "reading a consolidation member",
    )
    .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    if matches!(location, MemberLocation::Issued(_))
        && (directory.canonicalize().ok().as_deref() != Some(directory)
            || !Lease::is_book_dir(directory)
            || directory.join("book.keys").is_symlink())
    {
        return Err(Fail::Environment(
            "configured member directory is unavailable".into(),
        ));
    }
    if let Some(holder) = Lease::holder(directory, reader.lease_name) {
        return Err(LeaseError::Held {
            path: directory.join(reader.lease_name),
            holder,
        }
        .refusal(directory)
        .into());
    }
    let keys = BookKeys::load(&directory.join("book.keys"))?;
    let _lease = match Lease::acquire(
        directory,
        reader.lease_name,
        &format!("fa pid={} multi-book member", std::process::id()),
    ) {
        Ok(lease) => lease,
        Err(error @ LeaseError::Held { .. }) => return Err(error.refusal(directory).into()),
        Err(error @ LeaseError::Io { .. }) => {
            return Err(Fail::Environment(format!(
                "cannot acquire consolidation member lease: {error}"
            )));
        }
    };
    let mut book = Book::open_dir(directory, keys, Entropy::production())?;
    let actual = book.context().book_id;
    if let MemberLocation::Issued(grant) = location {
        if grant.id != actual {
            return Err(member_denied());
        }
        book.admit_current(capability)??;
    }
    admit_whole_book_read(
        &book,
        capability,
        reader.extra_ops,
        "reading a native consolidation member",
    )?;
    if spec
        .expected_book
        .is_some_and(|expected| expected != actual)
    {
        return Err(usage(
            format!(
                "member {} book_id does not match the opened book {}",
                spec.entity,
                actual.to_hex()
            ),
            HELP,
        ));
    }
    if !seen.insert(actual) {
        return Err(usage(
            "member book identities must be distinct from one another and the group book",
            HELP,
        ));
    }
    // A receipt advances the head. A later period in this same request
    // cannot use it to make a future selector valid, even after reopening.
    let original = if matches!(location, MemberLocation::Issued(_)) {
        match reader.heads.entry(actual) {
            std::collections::btree_map::Entry::Occupied(entry) => Some(*entry.get()),
            std::collections::btree_map::Entry::Vacant(entry) => {
                Some(*entry.insert(book.head(capability)??))
            }
        }
    } else {
        None
    };
    let (known_at, time) = spec.known_at.resolve(&book, capability, original)?;
    if let MemberLocation::Issued(grant) = location {
        let request = reader.request.ok_or_else(member_denied)?;
        let mut access = crate::cli::access_record_for(capability, &grant.principal, reader.args)?
            .ok_or_else(|| Fail::Internal("missing consolidation read receipt".into()))?;
        access.request_digest = fa_model::domain_digest(
            b"fa:consolidation-member-request:v1",
            &[
                &request,
                &actual.0,
                spec.period.as_bytes(),
                &known_at.0.to_be_bytes(),
            ],
        );
        crate::cli::BookSource::record_bound_access(&mut book, Some(access), Some(capability))?;
    }
    let translation = spec
        .translation
        .as_ref()
        .map(|translation| NativeCurrentRateSelection {
            reporting_unit: reader.reporting_unit,
            cta_account: translation.cta_account.clone(),
            closing_rate: translation.closing_rate,
            average_rate: translation.average_rate,
            historical_rates: translation.historical_rates.clone(),
            opening: reader
                .previous
                .and_then(|report| report.translation_carry(actual)),
        });
    let selection = NativeConsolidationSelection {
        intercompany: spec.intercompany.clone(),
        translation,
    };
    if let Some(time) = time {
        member_times.insert(actual, time);
    }
    let source = book.consolidation_source_selected(
        reader.principal,
        capability,
        &spec.period,
        Some(known_at),
        &selection,
    )??;
    // The source owns its authenticated immutable fold; the member handle and
    // lease can close before the next independent snapshot is loaded.
    Ok(NativeConsolidationMember {
        entity_code: spec.entity.clone(),
        source,
        mapping_version: spec.mapping_version,
        account_mapping: spec.accounts.clone(),
    })
}

/// The months of `--for` or `--compare` (fa-zynl), in date order. Member
/// books are consolidated one month (normal period) at a time.
struct MonthRange {
    label: String,
    months: Vec<String>,
}

impl MonthRange {
    fn resolve(calendar: &fa_time::FiscalCalendar, raw: &str) -> Result<Self, Fail> {
        let raw = raw.trim();
        let resolved = crate::cli::resolve_statement_selector(calendar, raw)?;
        if let Some(special) = resolved.adjustment_periods.first() {
            // The months of each fiscal year, first and last. A range across
            // a year end takes in that year's adjustment periods, so the fix
            // is one range per fiscal year, never the refused range again.
            let mut years: Vec<(&str, &String, &String)> = Vec::new();
            for code in resolved
                .periods
                .iter()
                .filter(|code| !resolved.adjustment_periods.contains(code))
            {
                let year = code.split_once('-').map_or(code.as_str(), |(year, _)| year);
                match years.last_mut() {
                    Some((last_year, _, last)) if *last_year == year => *last = code,
                    _ => years.push((year, code, code)),
                }
            }
            let fix = if years.is_empty() {
                "fa consolidate --period <month> --input members.json --book <group-dir> --json"
                    .to_string()
            } else {
                years
                    .iter()
                    .map(|(_, first, last)| {
                        let selector = if first == last {
                            (*first).clone()
                        } else {
                            format!("{first}..{last}")
                        };
                        format!(
                            "fa consolidate --for {selector} --input members.json --book <group-dir> --json"
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", then ")
            };
            return Err(usage(
                format!(
                    "member books are consolidated month by month, and {raw} includes the adjustment period {special}, which no member-book run selects"
                ),
                fix,
            ));
        }
        Ok(Self {
            label: raw.to_string(),
            months: resolved.periods,
        })
    }
}

/// `--for` and the `--compare` beside it.
struct RangeRequest {
    current: MonthRange,
    comparative: Option<MonthRange>,
}

impl RangeRequest {
    fn resolve(args: &Args, calendar: &fa_time::FiscalCalendar) -> Result<Option<Self>, Fail> {
        let Some(raw) = args.flag("--for") else {
            return Ok(None);
        };
        let current = MonthRange::resolve(calendar, raw)?;
        let comparative = args
            .flag("--compare")
            .map(|raw| MonthRange::resolve(calendar, raw))
            .transpose()?;
        if let Some(comparative) = &comparative
            && let Some(both) = comparative
                .months
                .iter()
                .find(|month| current.months.contains(month))
        {
            return Err(usage(
                format!(
                    "--compare {} and --for {} both include {both}",
                    comparative.label, current.label
                ),
                "compare an earlier range: fa consolidate --for FY2026-P01..FY2026-P12 --compare FY2025-P01..FY2025-P12 --input members.json --book <group-dir> --json",
            ));
        }
        Ok(Some(Self {
            current,
            comparative,
        }))
    }

    /// The range's last month: the manifest's current period.
    fn last(&self) -> &str {
        self.current.months.last().map_or("", String::as_str)
    }

    /// One month without a comparative is that month's own run.
    fn is_month(&self) -> bool {
        self.comparative.is_none() && self.current.months.len() == 1
    }

    /// Every month of the range before its last, and every comparative
    /// month, is a period of the manifest's history: name the first it lacks.
    fn check(&self, history: &[HistoricalPeriod]) -> Result<(), Fail> {
        let prior: BTreeSet<&str> = history.iter().map(|prior| prior.period.as_str()).collect();
        let earlier = &self.current.months[..self.current.months.len().saturating_sub(1)];
        let columns = std::iter::once(("--for", &self.current, earlier)).chain(
            self.comparative
                .iter()
                .map(|range| ("--compare", range, range.months.as_slice())),
        );
        for (flag, range, months) in columns {
            if let Some(missing) = months.iter().find(|month| !prior.contains(month.as_str())) {
                return Err(usage(
                    format!(
                        "{flag} {} needs {missing}, and the manifest's history has no {missing}",
                        range.label
                    ),
                    format!(
                        "add {{\"period\":\"{missing}\",\"known_at\":<group seq>,\"members\":[...]}} to history in date order, or choose a range whose months it has"
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// One month of a range of member books (fa-zynl): its own run, and what
/// the range sums.
pub(super) struct MonthRun {
    pub(super) period: String,
    pub(super) known_at: CommitSeq,
    pub(super) run_digest: Oid,
    pub(super) input_digest: Oid,
    pub(super) income_statement: fa::Statement,
    pub(super) income_eliminations: Vec<fa::consolidation::EliminationEntry>,
}

impl MonthRun {
    fn of(report: &NativeMultiBookConsolidation) -> Self {
        Self {
            period: report.group.period.clone(),
            known_at: report.group.known_at,
            run_digest: report.run_digest,
            input_digest: report.input_digest,
            income_statement: report.group.run.income_statement.clone(),
            income_eliminations: report.group.run.income_eliminations.clone(),
        }
    }
}

/// One column of a range of member books: the run of its last month and
/// the months it sums.
pub(super) struct RangeColumn<'a> {
    pub(super) label: &'a str,
    pub(super) report: &'a NativeMultiBookConsolidation,
    pub(super) member_times: &'a BTreeMap<Id128, fa::InstantSelection>,
    pub(super) months: &'a [MonthRun],
}

fn run_period(
    book: &mut Book,
    period: &str,
    known_at: CommitSeq,
    specs: &[MemberSpec],
    directories: &[MemberLocation<'_>],
    reader: &mut MemberReader<'_>,
    selection: &NativeGroupSelection,
) -> Result<
    (
        NativeMultiBookConsolidation,
        BTreeMap<Id128, fa::InstantSelection>,
    ),
    Fail,
> {
    let mut member_times = BTreeMap::new();
    let mut seen = BTreeSet::from([book.context().book_id]);
    let mut members = Vec::with_capacity(specs.len());
    for (spec, directory) in specs.iter().zip(directories) {
        members.push(
            source(directory, spec, reader, &mut seen, &mut member_times).map_err(
                |error| match (directory, error) {
                    (MemberLocation::Issued(_), Fail::Refusal(refusal))
                        if refusal.code == crate::lease::LEASE_HELD =>
                    {
                        Fail::Refusal(Refusal::new(
                            refusal.code,
                            refusal.exit,
                            "a consolidation member is busy",
                            refusal.cite,
                            "retry after the member writer releases its lease",
                        ))
                    }
                    (MemberLocation::Issued(_), Fail::Environment(_)) => {
                        Fail::Environment("configured consolidation member is unavailable".into())
                    }
                    (MemberLocation::Issued(_), Fail::Book(error))
                        if error.exit() == exit::ENVIRONMENT =>
                    {
                        Fail::Environment("cannot open the configured consolidation member".into())
                    }
                    (MemberLocation::Host(_), Fail::Refusal(mut refusal)) => {
                        refusal.message = format!("member {}: {}", spec.entity, refusal.message);
                        Fail::Refusal(refusal)
                    }
                    (_, error) => error,
                },
            )?,
        );
    }
    let report = book.consolidate_member_books_selected(
        reader.principal,
        reader.capability,
        period,
        Some(known_at),
        &members,
        selection,
    )??;
    if let Some(previous) = reader.previous {
        let next_start = previous.group.effective_through.0.checked_add(1);
        if !report
            .members
            .first()
            .is_some_and(|member| Some(member.snapshot.effective_from.0) == next_start)
        {
            return Err(usage(
                "history must replay contiguous group periods in chronological order through the requested period",
                HELP,
            ));
        }
    }
    Ok((report, member_times))
}

pub(super) fn command(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    admit_request(ctx, args)?;
    let member_access = ctx.authority().and_then(|a| a.member_access.clone());
    options(args)?;
    let expected = ExpectedRun::parse(args)?;
    let input = args.require("--input", "members.json or -")?;
    let output = args.flag("--output");
    let mut action = args
        .flag("--eliminations")
        .map(JournalAction::parse)
        .transpose()?;
    let retaining = matches!(action, Some(JournalAction::Retain));
    let mode = review::Mode::parse(args)?;
    let certification = certification::Request::parse(args)?;
    if output.is_some() && (retaining || mode.exporting() || certification.is_some()) {
        return Err(usage(
            "translated --output is a read-only export and must be the only output file",
            "run retention, --review-out or certification separately, then use --output with a manifest or with --review and --digest",
        ));
    }
    if retaining && mode.exporting() {
        return Err(usage(
            "export a read-only elimination preview or an already reviewed Workpaper separately from retention",
            HELP,
        ));
    }
    let export_run = output.is_some() || mode.exporting() || certification.is_some();
    let principal = ctx.principal(args);
    // Retention only writes to the group. Exports require Produce on every book.
    let (capability, group_ops, extra_ops): (_, &[fa_policy::Op], &[fa_policy::Op]) = if retaining {
        (
            ctx.capability(args, &["read", "post"])?,
            &[fa_policy::Op::Post],
            &[],
        )
    } else if export_run {
        (
            ctx.capability(args, &["read", "produce"])?,
            &[fa_policy::Op::Produce],
            &[fa_policy::Op::Produce],
        )
    } else {
        (ctx.capability(args, &["read"])?, &[], &[])
    };
    let (group_directory, _) = ctx.books.locate(args)?;
    let request = if member_access.is_some() {
        let crate::cli::Stdin::Forwarded(bytes) = &ctx.files.stdin else {
            return Err(usage("missing inline consolidation manifest", HELP));
        };
        Some(ctx.books.bind_member_manifest(bytes)?)
    } else {
        None
    };
    let mut group_head = None;
    let mut selected = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_whole_book_read(
            book,
            &capability,
            group_ops,
            "consolidating native member books",
        )?;
        if request.is_some() {
            let (at, time) = known_at_selection(args, book, &capability)?;
            crate::cli::reject_future_whole_book_prefix(book, &capability, at)?;
            group_head = Some(book.head(&capability)??);
            selected = Some((at.or(group_head), time));
        }
        Ok(())
    })?;
    let group_id = book.context().book_id;
    // fa-zynl: a range of months resolves through the group's calendar; its
    // last month is the manifest's current period.
    let requested = RangeRequest::resolve(args, &book.context().calendar)?;
    let period = match (&requested, args.flag("--period")) {
        (Some(range), _) => range.last().to_string(),
        (None, Some(period)) => period.to_string(),
        (None, None) => return Err(usage("name one --period or --for", HELP)),
    };
    let period = period.as_str();
    let range = requested.filter(|range| !range.is_month());
    // fa-bfrg: a range certificate binds two or more certified months.
    let certifying_range = range.is_some() && certification.is_some();
    if certification.is_some() && args.flag("--for").is_some() && range.is_none() {
        return Err(usage(
            format!("a range certificate binds two or more months, and {period} is one"),
            format!(
                "certify {period} on its own: fa consolidate --period {period} --input locations.json --review <file> --digest <review_digest> --certify --dry-run --book <group-dir> --json"
            ),
        ));
    }
    let mut review = mode.open(&ctx.files, group_id)?;
    let (input, known_at, group_time) =
        if let Some(bytes) = review.as_ref().and_then(review::Review::original) {
            let (mut manifest, cutoff, saved_action) =
                review::restore(bytes, &ctx.files, input, period, group_id)?;
            action = saved_action;
            let (known_at, time) = cutoff.resolve(&book, &capability, group_head)?;
            manifest.selection.export_translation = output.is_some();
            manifest.selection.export_sources = args.switch("--include-sources");
            (manifest, known_at, time)
        } else {
            let (known_at, time) = match selected {
                Some(selection) => selection,
                None => known_at_selection(args, &book, &capability)?,
            };
            let instant = time.as_ref().map(|time| time.resolution.requested_utc_ns);
            let document = ctx.files.read_text(input)?;
            let mut manifest = parse(
                &parse_json(input, &document)?,
                instant,
                period,
                action.is_some(),
            )?;
            manifest.selection.export_translation = output.is_some();
            manifest.selection.export_sources = args.switch("--include-sources");
            let resolved_at = match known_at {
                Some(seq) => seq,
                None => book.head(&capability)??,
            };
            (manifest, resolved_at, time)
        };
    ctx.out.time_selection(group_time.as_ref());
    if input.history.iter().any(|prior| prior.period == period) {
        return Err(usage(
            format!("history must not contain the requested current group period {period}"),
            format!(
                "remove {period} from history: the manifest's own members and selection are its run, and a range's last month is that period"
            ),
        ));
    }
    if let Some(range) = &range {
        range.check(&input.history)?;
    }
    if certifying_range && input.supersedes.is_some() {
        return Err(usage(
            "a corrected month (supersedes) is certified on its own, not in a range certificate",
            format!(
                "certify the correction with fa consolidate --period {period} --input locations.json --review <file> --digest <review_digest> --certify --dry-run, then list its certificate in --month-certificates without supersedes in the range's manifest"
            ),
        ));
    }
    let historical_frontiers = input
        .history
        .iter()
        .map(|prior| prior.known_at.resolve(&book, &capability, group_head))
        .collect::<Result<Vec<_>, _>>()?;
    if historical_frontiers
        .windows(2)
        .any(|pair| pair[0].0 > pair[1].0)
    {
        return Err(usage(
            "historical group known_at values must not move backwards",
            HELP,
        ));
    }
    if historical_frontiers
        .last()
        .is_some_and(|prior| prior.0 > known_at)
    {
        return Err(usage(
            "historical group known_at cannot exceed the current group known_at",
            HELP,
        ));
    }
    // Parse the complete history and validate every path before loading any
    // member. Opening carrying amounts are minted only by successful native
    // computations; a manifest can never assert them.
    let historical_directories = input
        .history
        .iter()
        .map(|prior| {
            directories(
                &ctx.files,
                &group_directory,
                group_id,
                &prior.members,
                member_access.as_deref(),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let current_directories = directories(
        &ctx.files,
        &group_directory,
        group_id,
        &input.members,
        member_access.as_deref(),
    )?;
    let revision = if let Some((prior, digest)) = &input.supersedes {
        let (frontier, time) = prior.known_at.resolve(&book, &capability, group_head)?;
        if frontier > known_at
            || historical_frontiers
                .last()
                .is_some_and(|at| at.0 > frontier)
        {
            return Err(usage(
                "superseded group prefix must fall between history and the current run",
                HELP,
            ));
        }
        Some((
            prior,
            *digest,
            frontier,
            time,
            directories(
                &ctx.files,
                &group_directory,
                group_id,
                &prior.members,
                member_access.as_deref(),
            )?,
        ))
    } else {
        None
    };
    let lease_name = crate::verbs::registry()
        .map_err(|error| Fail::Internal(error.to_string()))?
        .daemon
        .lease
        .clone();
    // The reporting currency is the group book's base unit, which genesis
    // journals in its BookSpec (the runtime BookContext does not carry it).
    let reporting_unit = book.base_unit();
    let mut heads = BTreeMap::new();
    let mut previous = None;
    // fa-zynl: the months of a range, each its own run, as they replay.
    let mut current_months = Vec::new();
    // fa-bfrg: and, for a range certificate, each month's movement journals.
    let mut range_journals = Vec::new();
    let mut comparative_months = Vec::new();
    let mut comparative_last = None;
    for ((prior, directories), (frontier, time)) in input
        .history
        .iter()
        .zip(&historical_directories)
        .zip(historical_frontiers)
    {
        let mut reader = MemberReader {
            args,
            request,
            heads: &mut heads,
            lease_name: &lease_name,
            principal,
            capability: &capability,
            extra_ops,
            reporting_unit,
            previous: previous.as_ref(),
        };
        let (report, times) = run_period(
            &mut book,
            &prior.period,
            frontier,
            &prior.members,
            directories,
            &mut reader,
            &prior.selection,
        )?;
        if let Some(review) = &mut review {
            let view = super::native_view(&book, &report, &times, None)?;
            review.capture(&report, &prior.members, time.as_ref(), &view)?;
        }
        if let Some(range) = &range {
            if range.current.months.contains(&prior.period) {
                current_months.push(MonthRun::of(&report));
                if certifying_range {
                    range_journals.push(RangeMonthJournals::of(&report, previous.as_ref())?);
                }
            }
            if let Some(comparative) = &range.comparative
                && comparative.months.contains(&prior.period)
            {
                comparative_months.push(MonthRun::of(&report));
                if comparative.months.last() == Some(&prior.period) {
                    comparative_last = Some((report.clone(), times));
                }
            }
        }
        previous = Some(report);
    }
    let mut reader = MemberReader {
        args,
        request,
        heads: &mut heads,
        lease_name: &lease_name,
        principal,
        capability: &capability,
        extra_ops,
        reporting_unit,
        previous: previous.as_ref(),
    };
    // A superseded run is a peer of the requested run. Replay both against
    // the same preceding period so it cannot become its own FX opening.
    let superseded = if let Some((prior, expected, frontier, time, paths)) = revision {
        let (old, times) = run_period(
            &mut book,
            period,
            frontier,
            &prior.members,
            &paths,
            &mut reader,
            &prior.selection,
        )?;
        if old.run_digest != expected {
            return Err(Fail::Verification {
                message: "superseded run_digest differs from the original native replay".into(),
                detail: Json::Null,
                cite: Some("FA-INV-13".into()),
                fix: Some("supply the original run digest, member pins, mapping versions, ownership selections and translation history".into()),
            });
        }
        if let Some(review) = &mut review {
            let view = super::native_view(&book, &old, &times, None)?;
            review.capture_superseded(&old, &prior.members, time.as_ref(), &view)?;
        }
        Some(old)
    } else {
        None
    };
    let (mut report, member_times) = run_period(
        &mut book,
        period,
        known_at,
        &input.members,
        &current_directories,
        &mut reader,
        &input.selection,
    )?;
    // A mismatch must precede Workpaper retention, certification and every
    // file output. An attempted bound read still has its access receipts.
    if let Some(expected) = expected {
        expected.check(&report)?;
    }
    if let Some(range) = &range {
        current_months.push(MonthRun::of(&report));
        let certified = match certification {
            Some(request) => {
                range_journals.push(RangeMonthJournals::of(&report, previous.as_ref())?);
                let listing = args.require("--month-certificates", RANGE_CERTIFY_HELP)?;
                let (certificate, human) = request.execute_range(
                    &mut book,
                    &capability,
                    &range.current.label,
                    &range_journals,
                    listing,
                    &ctx.files,
                )?;
                let proposal = certificate
                    .get("proposal_digest")
                    .and_then(Json::as_str)
                    .map(str::to_string);
                Some(super::RangeCertified {
                    certificate,
                    human,
                    next: range_next_steps(
                        args,
                        &range.current.label,
                        report.group.known_at,
                        proposal.as_deref(),
                    ),
                })
            }
            None => None,
        };
        let comparative = match (&range.comparative, &comparative_last) {
            (Some(comparative), Some((report, member_times))) => Some(RangeColumn {
                label: &comparative.label,
                report,
                member_times,
                months: &comparative_months,
            }),
            (Some(_), None) => {
                return Err(Fail::Internal(
                    "the comparative range's last month was not replayed".into(),
                ));
            }
            (None, _) => None,
        };
        return super::render_member_range(
            &ctx.out,
            &book,
            RangeColumn {
                label: &range.current.label,
                report: &report,
                member_times: &member_times,
                months: &current_months,
            },
            comparative,
            certified,
        );
    }
    let journal = action
        .map(|action| {
            JournalView::execute(
                &mut book,
                &capability,
                action,
                &report,
                superseded.as_ref().or(previous.as_ref()),
            )
        })
        .transpose()?;
    // A saved review binds the native run (including the translated bytes)
    // before any file is exported. Compare that exact view first. The three
    // file-specific digests belong only to the successful export receipt.
    let pending = review
        .as_ref()
        .and_then(|_| report.translation_artifact.take());
    let mut view = super::native_view(&book, &report, &member_times, journal.as_ref())?;
    let status = if let Some(mut review) = review {
        review.capture(&report, &input.members, group_time.as_ref(), &view)?;
        Some(review.finish(&ctx.files)?)
    } else {
        None
    };
    if let Some(artifact) = pending {
        report.translation_artifact = Some(artifact);
        view = super::native_view(&book, &report, &member_times, journal.as_ref())?;
    }
    if let Some(path) = output {
        let artifact = report.translation_artifact.as_ref().ok_or_else(|| {
            Fail::Internal("native consolidation omitted the requested translated run".into())
        })?;
        // Keep the bare run and its pins identical. The additional evidence
        // is disclosed only on an explicit host export, in the same file.
        let sources = if args.switch("--include-sources") {
            Some(artifact.source_bytes.as_deref().ok_or_else(|| {
                Fail::Internal("native consolidation omitted the requested sources".into())
            })?)
        } else {
            None
        };
        let format: &[u8] = if sources.is_some() {
            b"fa:translated-multi-book-sources:v1"
        } else {
            b"fa:translated-multi-book-evidence:v1"
        };
        let include_plan = args.switch("--include-plan") || sources.is_some();
        let extra = if include_plan {
            format.len() + 8 + artifact.plan_bytes.len() + sources.map_or(0, |s| 4 + s.len())
        } else {
            0
        };
        // fa-txeu: the group run digest's other commitments wrap whichever
        // file the switches above produce, so fa-verify can recompute the
        // digest a month's group certificate binds.
        let group_format: &[u8] = b"fa:translated-multi-book-group:v1";
        let include_group = args.switch("--include-group");
        let group_extra = if include_group {
            let group = &artifact.group;
            group_format.len() + 44 + group.spec_bytes.len() + group.group_bytes.len()
        } else {
            0
        };
        if artifact
            .bytes
            .len()
            .saturating_add(extra)
            .saturating_add(group_extra)
            > MAX_OFFLINE_BYTES
        {
            return Err(usage(
                "translated run exceeds the 64 MiB fa-verify input limit",
                "omit --output to review the full consolidation without exporting a file",
            ));
        }
        let package;
        let bytes = if include_plan {
            let mut w = fa_model::Writer::new();
            w.fixed(format)
                .bytes(&artifact.bytes)
                .bytes(&artifact.plan_bytes);
            if let Some(sources) = sources {
                w.bytes(sources);
            }
            package = w
                .finish()
                .map_err(|error| Fail::Internal(error.to_string()))?;
            &package
        } else {
            &artifact.bytes
        };
        let wrapped;
        let bytes = if include_group {
            let group = &artifact.group;
            let mut w = fa_model::Writer::new();
            w.fixed(group_format)
                .bytes(&group.spec_bytes)
                .bytes(&group.group_bytes)
                .fixed(&group.evidence_digest.0)
                .bytes(bytes);
            wrapped = w
                .finish()
                .map_err(|error| Fail::Internal(error.to_string()))?;
            &wrapped
        } else {
            bytes
        };
        write_new_output_file(&ctx.files, path, bytes, "translated run", "--output")?;
    }
    if let Some(request) = certification {
        let Some((digest, true)) = status.as_ref() else {
            return Err(review::mismatch(
                "group certification requires a verified native review",
            ));
        };
        let Some(journal) = journal.as_ref().filter(|j| j.review.is_some()) else {
            return Err(review::mismatch(
                "group certification requires an independently reviewed elimination Workpaper",
            ));
        };
        let review_digest = Oid(crate::cli::parse_digest(digest, "verified review digest")?);
        request.execute(
            &mut book,
            &capability,
            journal,
            review_digest,
            &ctx.files,
            &mut view,
        )?;
    }
    let proposal = view
        .group_certificate
        .get("proposal_digest")
        .and_then(Json::as_str)
        .map(str::to_string);
    view.next = next_steps(
        args,
        period,
        &report,
        journal.as_ref(),
        status.as_ref(),
        proposal.as_deref(),
    );
    view.emit(
        &ctx.out,
        &book,
        report.group.known_at,
        None,
        status
            .as_ref()
            .map(|(digest, verified)| (digest.as_str(), *verified)),
    );
    Ok(())
}

/// Where the member books are: only the person running the commands knows.
const LOCATIONS: &str = "<locations.json>";
const CERTIFICATE_FILE: &str = "<certificate-file>";
const RANGE_CERTIFICATE_FILE: &str = "<range-certificate-file>";

/// `value` as one shell word: as it is when it is plainly safe, else quoted.
fn shell_word(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_./:+@".contains(&byte))
    {
        value.to_string()
    } else {
        crate::cli::quoted_argument(value)
    }
}

/// Who runs the command and what they were granted, as given.
fn author_flags(args: &Args) -> String {
    let mut author = args
        .flag("--as")
        .map_or_else(String::new, |who| format!(" --as {}", shell_word(who)));
    for grant in args.flag_all("--grant") {
        author.push_str(&format!(" --grant {}", shell_word(grant)));
    }
    author
}

/// The commands that take a range of certified months on to its range
/// certificate (fa-bfrg): approve the plan, certify, then check the file.
/// Each repeats the group sequence `known_at` of the range's last month,
/// whose run its certificate binds.
fn range_next_steps(
    args: &Args,
    label: &str,
    known_at: CommitSeq,
    proposal: Option<&str>,
) -> Vec<(String, String)> {
    let author = author_flags(args);
    let cutoff = match args
        .flag("--as-known-at")
        .or_else(|| args.flag("--known-at"))
    {
        Some(given) if given != "HEAD" => shell_word(given),
        _ => known_at.0.to_string(),
    };
    let functional = if args.switch("--functional") {
        " --functional"
    } else {
        ""
    };
    let input = args.flag("--input").map(shell_word).unwrap_or_default();
    let listing = args
        .flag("--month-certificates")
        .map(shell_word)
        .unwrap_or_default();
    let label = shell_word(label);
    let run = |rest: &str| {
        format!(
            "fa consolidate --for {label} --as-known-at {cutoff} --input {input}{functional} --month-certificates {listing}{rest}{author} --json"
        )
    };
    let check = |path: &str| {
        (
            run(&format!(" --certificate {path}")),
            "check every byte of the range certificate against the member books, the months' certificates and the approval policy in force".to_string(),
        )
    };
    if args.flag("--certificate").is_some() {
        return Vec::new();
    }
    if let Some(approval) = args.flag("--approval") {
        return match args.flag("--certificate-out") {
            Some(path) => vec![check(&shell_word(path))],
            None => vec![
                (
                    run(&format!(
                        " --certify --approval {} --certificate-out {RANGE_CERTIFICATE_FILE}",
                        shell_word(approval)
                    )),
                    "save the range certificate in a new file; the same approval gives the same bytes".to_string(),
                ),
                check(RANGE_CERTIFICATE_FILE),
            ],
        };
    }
    let Some(proposal) = proposal else {
        return Vec::new();
    };
    vec![
        (
            format!("fa approve --proposal {proposal} --as <approver> --sign-key <key-file> --json"),
            "a Human who prepared none of the months' Workpapers approves the range; the approval_vid it prints goes into the next command".to_string(),
        ),
        (
            run(&format!(
                " --certify --approval <approval_vid> --certificate-out {RANGE_CERTIFICATE_FILE}"
            )),
            "produce the range certificate from that approval".to_string(),
        ),
    ]
}

/// The commands that take a group report on to its certificate, the next
/// first (fa-y8ou). What this run knows is filled in: the period, the group
/// sequence, the manifest, the Workpaper, the review file and its digest, the
/// proposal, the approval and the certificate file. Only who signs, with
/// which key, where the member books are and the names of new files are left
/// blank. Like every `next_actions` command they omit `--book`.
fn next_steps(
    args: &Args,
    period: &str,
    report: &NativeMultiBookConsolidation,
    journal: Option<&JournalView>,
    review: Option<&(String, bool)>,
    proposal: Option<&str>,
) -> Vec<(String, String)> {
    let word = shell_word;
    let author = author_flags(args);
    let functional = if args.switch("--functional") {
        " --functional"
    } else {
        ""
    };
    let period = word(period);
    let input = args.flag("--input").map(word).unwrap_or_default();
    // A given instant is repeated, since a member may inherit it. Otherwise
    // the sequence this run read: HEAD moves once the Workpaper is stored.
    let cutoff = match args
        .flag("--as-known-at")
        .or_else(|| args.flag("--known-at"))
    {
        Some(given) if given != "HEAD" => word(given),
        _ => report.group.known_at.0.to_string(),
    };
    let run = |rest: &str| {
        format!(
            "fa consolidate --period {period} --as-known-at {cutoff} --input {input}{functional}{rest}{author} --json"
        )
    };
    let replay = |locations: &str, file: &str, digest: &str, rest: &str| {
        format!(
            "fa consolidate --period {period} --input {locations}{functional} --review {file} --digest {digest}{rest}{author} --json"
        )
    };
    let document = journal
        .and_then(|view| {
            view.receipt
                .as_ref()
                .map(|receipt| receipt.oid)
                .or_else(|| view.review.as_ref().map(|(oid, _)| *oid))
        })
        .map(|oid| crate::cli::hex(&oid.0));
    let reviewed = journal.is_some_and(|view| view.review.is_some());

    // A saved review replayed: certify it, or check the certificate.
    if let (Some(file), Some(digest)) = (args.flag("--review"), args.flag("--digest")) {
        let (file, digest) = (word(file), word(digest));
        let check = |path: &str| {
            (
                replay(&input, &file, &digest, &format!(" --certificate {path}")),
                "check every byte of the group certificate against the member books and the approval policy in force".to_string(),
            )
        };
        if args.flag("--certificate").is_some() {
            return Vec::new();
        }
        if let Some(approval) = args.flag("--approval") {
            return match args.flag("--certificate-out") {
                Some(path) => vec![check(&word(path))],
                None => vec![
                    (
                        replay(
                            &input,
                            &file,
                            &digest,
                            &format!(
                                " --certify --approval {} --certificate-out {CERTIFICATE_FILE}",
                                word(approval)
                            ),
                        ),
                        "save the group certificate in a new file; the same approval gives the same bytes".to_string(),
                    ),
                    check(CERTIFICATE_FILE),
                ],
            };
        }
        if let Some(proposal) = proposal {
            return vec![
                (
                    format!(
                        "fa approve --proposal {proposal} --as <approver> --sign-key <key-file> --json"
                    ),
                    "a Human who did not store the Workpaper approves this statement set; the approval_vid it prints goes into the next command".to_string(),
                ),
                (
                    replay(
                        &input,
                        &file,
                        &digest,
                        &format!(
                            " --certify --approval <approval_vid> --certificate-out {CERTIFICATE_FILE}"
                        ),
                    ),
                    "produce the group certificate from that approval".to_string(),
                ),
            ];
        }
        if reviewed && review.is_some_and(|(_, verified)| *verified) {
            return vec![(
                replay(&input, &file, &digest, " --certify --dry-run"),
                "plan the group certificate; the plan names the proposal_digest to approve"
                    .to_string(),
            )];
        }
        return Vec::new();
    }

    let members = report
        .members
        .iter()
        .map(|member| member.snapshot.book_id.to_hex())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ");
    let locations = format!(
        "{LOCATIONS} is a JSON object that maps the book ID of every member in the review, of this period and of its history, to the member's directory, such as {{\"<book_id>\": \"<directory>\"}}; this period's members are {members}"
    );

    // A review just saved: replay it, from the member books' directories.
    if let (Some(file), Some((digest, _))) = (args.flag("--review-out"), review) {
        let (file, digest) = (word(file), word(digest.as_str()));
        return vec![if reviewed {
            (
                replay(LOCATIONS, &file, &digest, " --certify --dry-run"),
                format!(
                    "plan the group certificate from the saved review; keep its review_digest apart from the file. {locations}"
                ),
            )
        } else {
            (
                replay(LOCATIONS, &file, &digest, ""),
                format!(
                    "replay the saved review against the member books; a group certificate also needs a Workpaper that another person reviewed (--eliminations retain, then fa document attest review). {locations}"
                ),
            )
        }];
    }

    // From an elimination preview to a reviewed Workpaper and its review.
    let save_review = |document: &str| {
        run(&format!(
            " --eliminations D:{document} --review-out <review-file>"
        ))
    };
    match (args.flag("--eliminations"), document) {
        (Some("preview"), _) => vec![(
            run(" --eliminations retain"),
            "store these eliminations as a Workpaper in the group book (read and post); every later step repeats this --as-known-at, the group's sequence before the Workpaper".to_string(),
        )],
        (Some("retain"), Some(document)) => vec![
            (
                format!(
                    "fa document attest review {document} --as <reviewer> --sign-key <key-file> --json"
                ),
                "a Human who did not store the Workpaper reviews it; a reviewer with no registered signing key leaves out --sign-key (FA-REF-206)".to_string(),
            ),
            (
                save_review(&document),
                "after that review: check the Workpaper against this run and save the review in a new file; keep its review_digest apart from the file".to_string(),
            ),
        ],
        (Some(_), Some(document)) if reviewed => vec![(
            save_review(&document),
            "save the review that certification replays, in a new file; keep its review_digest apart from the file".to_string(),
        )],
        _ => Vec::new(),
    }
}
