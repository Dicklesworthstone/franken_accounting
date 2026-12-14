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
use crate::cli::{
    Ctx, Fail, Files, admit_whole_book_read, known_at_selection, parse_json, parse_vid, usage,
    write_new_output_file,
};
use crate::json::Json;
use crate::lease::{Lease, LeaseError};

mod certification;
mod review;

const HELP: &str = "fa consolidate --period FY2026-P03 --input members.json [--as-known-at <group-seq|RFC3339>] [--functional] [--eliminations preview|retain|D:<oid>] [--review-out <new-file> | --review <file> --digest <review_digest>] [--certify --dry-run | --certify --approval <vid> [--certificate-out <file>] | --certificate <file>] --book <group-dir> --json; each member names entity, book, period, known_at (positive sequence or RFC3339 instant; omit to inherit an explicit group instant), positive mapping_version and accounts mapping local codes to group codes; optional group ownership [{parent, subsidiary, investment_account}] binds every active OWNS edge to a group investment account without supplying stakes; optional intercompany selects exact reciprocal entry/digest/leg and counterparty book/entry/digest/leg endpoints without supplying amounts; foreign members also name translation {cta_account, closing_rate, average_rate, historical_rates} using retained Rate OIDs; optional history contains prior {period, known_at, members, ownership?} manifests in contiguous chronological order; optional supersedes {known_at, members, ownership?, run_digest} replays the original current-period run for a correction; book paths resolve against the command working directory";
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
    ) -> Result<(CommitSeq, Option<fa::InstantSelection>), Fail> {
        let (requested, frontier, expected) = match self {
            Self::Sequence(seq) => return Ok((seq, None)),
            Self::Instant(ns) => (ns, None, None),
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
    lease_name: &'a str,
    principal: VId,
    capability: &'a Capability,
    extra_ops: &'a [fa_policy::Op],
    reporting_unit: UnitId,
    previous: Option<&'a NativeMultiBookConsolidation>,
}

pub(super) fn admit_host(ctx: &Ctx<'_>) -> Result<(), Fail> {
    if ctx.authority().is_none() && !ctx.routed_through_daemon() {
        return Ok(());
    }
    Err(Refusal::new(
        fa_journal::refusal::code::CAPABILITY,
        exit::SAFETY,
        "native multi-book consolidation opens member directories only in the unbound host CLI",
        "plan §14.2 (a bound book or daemon request cannot acquire authority over arbitrary host books)",
        "run fa consolidate --input members.json --book <group-dir> directly on the host without a token or daemon",
    )
    .into())
}

fn options(args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 1
        || args.flag_all("--input").len() != 1
        || args.flag_all("--period").len() != 1
    {
        return Err(usage(
            "multi-book consolidation requires one --input and one --period",
            HELP,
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
            "--output",
            "--review-out",
            "--review",
            "--digest",
            "--eliminations",
            "--certificate",
            "--certificate-out",
            "--approval",
            "--period",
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

fn directories(
    files: &Files,
    group_directory: &Path,
    group_id: Id128,
    specs: &[MemberSpec],
) -> Result<Vec<PathBuf>, Fail> {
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
        result.push(directory);
    }
    Ok(result)
}

fn source(
    directory: &Path,
    spec: &MemberSpec,
    reader: &MemberReader<'_>,
    seen: &mut BTreeSet<Id128>,
    member_times: &mut BTreeMap<Id128, fa::InstantSelection>,
) -> Result<NativeConsolidationMember, Fail> {
    // Read/whole-book authority is checked before any member file. A live
    // writer is a conflict, including when a member's key file is unreadable.
    fa_policy::require(
        reader.capability,
        fa_policy::Op::Read,
        "reading a consolidation member",
    )
    .and_then(|()| fa_policy::reach(reader.capability, &fa_policy::Reach::whole_book(true), None))
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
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
    admit_whole_book_read(
        &book,
        reader.capability,
        reader.extra_ops,
        "reading a native consolidation member",
    )?;
    let actual = book.context().book_id;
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
    let (known_at, time) = spec.known_at.resolve(&book, reader.capability)?;
    if let Some(time) = time {
        member_times.insert(actual, time);
    }
    let source = book.consolidation_source_selected(
        reader.principal,
        reader.capability,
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

fn run_period(
    book: &mut Book,
    period: &str,
    known_at: CommitSeq,
    specs: &[MemberSpec],
    directories: &[PathBuf],
    reader: &MemberReader<'_>,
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
        members.push(source(
            directory,
            spec,
            reader,
            &mut seen,
            &mut member_times,
        )?);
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
    admit_host(ctx)?;
    options(args)?;
    let input = args.require("--input", "members.json or -")?;
    let period = args.require("--period", "one group period")?;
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
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_whole_book_read(
            book,
            &capability,
            group_ops,
            "consolidating native member books",
        )
    })?;
    let group_id = book.context().book_id;
    let mut review = mode.open(&ctx.files, group_id)?;
    let (input, known_at, group_time) =
        if let Some(bytes) = review.as_ref().and_then(review::Review::original) {
            let (mut manifest, cutoff, saved_action) =
                review::restore(bytes, &ctx.files, input, period, group_id)?;
            action = saved_action;
            let (known_at, time) = cutoff.resolve(&book, &capability)?;
            manifest.selection.export_translation = output.is_some();
            (manifest, known_at, time)
        } else {
            let (known_at, time) = known_at_selection(args, &book)?;
            let instant = time.as_ref().map(|time| time.resolution.requested_utc_ns);
            let document = ctx.files.read_text(input)?;
            let mut manifest = parse(
                &parse_json(input, &document)?,
                instant,
                period,
                action.is_some(),
            )?;
            manifest.selection.export_translation = output.is_some();
            (manifest, known_at.unwrap_or(book.head()?), time)
        };
    ctx.out.time_selection(group_time.as_ref());
    if input.history.iter().any(|prior| prior.period == period) {
        return Err(usage(
            "history must not contain the requested current group period",
            HELP,
        ));
    }
    let historical_frontiers = input
        .history
        .iter()
        .map(|prior| prior.known_at.resolve(&book, &capability))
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
        .map(|prior| directories(&ctx.files, &group_directory, group_id, &prior.members))
        .collect::<Result<Vec<_>, _>>()?;
    let current_directories = directories(&ctx.files, &group_directory, group_id, &input.members)?;
    let revision = if let Some((prior, digest)) = &input.supersedes {
        let (frontier, time) = prior.known_at.resolve(&book, &capability)?;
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
            directories(&ctx.files, &group_directory, group_id, &prior.members)?,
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
    let reporting_unit = book.spec()?.base_unit;
    let mut previous = None;
    for ((prior, directories), (frontier, time)) in input
        .history
        .iter()
        .zip(&historical_directories)
        .zip(historical_frontiers)
    {
        let reader = MemberReader {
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
            &reader,
            &prior.selection,
        )?;
        if let Some(review) = &mut review {
            let view = super::native_view(&book, &report, &times, None)?;
            review.capture(&report, &prior.members, time.as_ref(), &view)?;
        }
        previous = Some(report);
    }
    let reader = MemberReader {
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
            &reader,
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
        &reader,
        &input.selection,
    )?;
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
        if artifact.bytes.len() > MAX_OFFLINE_BYTES {
            return Err(usage(
                "translated run exceeds the 64 MiB fa-verify input limit",
                "omit --output to review the full consolidation without exporting a file",
            ));
        }
        write_new_output_file(
            &ctx.files,
            path,
            &artifact.bytes,
            "translated run",
            "--output",
        )?;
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
