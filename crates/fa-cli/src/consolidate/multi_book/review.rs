//! A review binds the inputs and the complete report for each period. Only
//! the caller's location map can name host paths. No balance, rate, carry,
//! timestamp resolution or permission is imported from the saved result.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use super::super::{ConsolidationView, parse_id128_hex};
use super::{
    Args, Cutoff, Fail, Files, HistoricalPeriod, Id128, Input, JournalAction, Json, MAX_HISTORY,
    MemberSpec, NativeIntercompanySelection, NativeMultiBookConsolidation, Oid, TranslationSpec,
    group_selection, parse_json, parse_members, positive_u64, text, usage,
};
use crate::cli::{hex, parse_digest, time_selection_json, write_review_file};
use crate::json::{obj, s};
use fgdb_types::CommitSeq;

const FORMAT: &str = "fa:native-consolidation-review:v1";
const LIMIT: usize = 16 * 1024 * 1024;
const HELP: &str = "fa consolidate --period <period> --input members.json --review-out <new-file> or --input locations.json --review <file> --digest <saved-review-digest> --book <group-dir>";

pub(super) fn mismatch(message: &str) -> Fail {
    Fail::Verification {
        message: format!("native consolidation review failed verification: {message}"),
        detail: Json::Null,
        cite: Some("plan §12 (consolidation at retained source coordinates)".into()),
        fix: Some(
            "check the independently saved digest, group book and original member books".into(),
        ),
    }
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    fa_model::domain_digest(FORMAT.as_bytes(), &[bytes])
}

fn size_check(len: usize) -> Result<(), Fail> {
    if len > LIMIT {
        return Err(usage("a native consolidation review exceeds 16 MiB", HELP));
    }
    Ok(())
}

pub(super) enum Mode<'a> {
    Read,
    Export(&'a str),
    Replay(&'a str, [u8; 32]),
}

impl<'a> Mode<'a> {
    pub(super) fn parse(args: &'a Args) -> Result<Self, Fail> {
        match (
            args.flag("--review-out"),
            args.flag("--review"),
            args.flag("--digest"),
        ) {
            (None, None, None) => Ok(Self::Read),
            (Some(path), None, None) if !path.is_empty() && path != "-" => Ok(Self::Export(path)),
            (None, Some(path), Some(pin)) if !path.is_empty() && path != "-" => {
                if ["--known-at", "--as-known-at", "--eliminations"]
                    .iter()
                    .any(|flag| args.flag(flag).is_some())
                {
                    return Err(usage(
                        "review replay fixes the group and member cutoffs and the elimination selection",
                        HELP,
                    ));
                }
                Ok(Self::Replay(path, parse_digest(pin, "--digest")?))
            }
            _ => Err(usage(
                "choose --review-out with a new file or pair --review with --digest",
                HELP,
            )),
        }
    }

    pub(super) fn exporting(&self) -> bool {
        matches!(self, Self::Export(_))
    }

    pub(super) fn open(self, files: &Files, group: Id128) -> Result<Option<Review<'a>>, Fail> {
        let target = match self {
            Self::Read => return Ok(None),
            Self::Export(path) => Target::Export(path),
            Self::Replay(path, pin) => {
                let mut bytes = Vec::new();
                std::fs::File::open(files.resolve(path))
                    .and_then(|file| file.take(LIMIT as u64 + 1).read_to_end(&mut bytes))
                    .map_err(|error| {
                        usage(
                            format!("cannot read consolidation review {path}: {error}"),
                            HELP,
                        )
                    })?;
                size_check(bytes.len())?;
                if digest(&bytes) != pin {
                    return Err(mismatch(
                        "the file does not match the supplied review digest",
                    ));
                }
                Target::Replay(bytes)
            }
        };
        Ok(Some(Review {
            target,
            group,
            periods: Vec::new(),
            supersedes: Json::Null,
            size: 0,
        }))
    }
}

enum Target<'a> {
    Export(&'a str),
    Replay(Vec<u8>),
}

pub(super) struct Review<'a> {
    target: Target<'a>,
    group: Id128,
    periods: Vec<Json>,
    supersedes: Json,
    size: usize,
}

impl Review<'_> {
    pub(super) fn original(&self) -> Option<&[u8]> {
        match &self.target {
            Target::Replay(bytes) => Some(bytes),
            Target::Export(_) => None,
        }
    }

    fn period(
        &mut self,
        report: &NativeMultiBookConsolidation,
        specs: &[MemberSpec],
        time: Option<&fa::InstantSelection>,
        view: &ConsolidationView,
    ) -> Result<Json, Fail> {
        let selected: BTreeMap<_, _> = specs.iter().map(|spec| (&spec.entity, spec)).collect();
        let mut members = BTreeMap::new();
        for binding in &report.members {
            let entity = report
                .group
                .entity_codes
                .get(&binding.entity_id)
                .ok_or_else(|| Fail::Internal("missing native member entity".into()))?;
            let spec = selected
                .get(&entity)
                .ok_or_else(|| Fail::Internal("missing native member selection".into()))?;
            let snapshot = &binding.snapshot;
            members.insert(
                entity,
                member_json(spec, snapshot.book_id, snapshot.known_at),
            );
        }
        if members.len() != specs.len() {
            return Err(Fail::Internal("incomplete native member selections".into()));
        }
        // Freeze even an inferred investment assignment. On replay the
        // journal must still supply each edge and its actual ownership bps.
        let mut ownership: Vec<_> = report.ownership.iter().collect();
        ownership.sort_by_key(|binding| (&binding.parent, &binding.subsidiary));
        let ownership = ownership
            .into_iter()
            .map(|binding| {
                obj(vec![
                    ("parent", s(&binding.parent)),
                    ("subsidiary", s(&binding.subsidiary)),
                    ("investment_account", s(&binding.investment_account)),
                ])
            })
            .collect();
        let period = obj(vec![
            ("period", s(&report.group.period)),
            ("known_at", Json::Int(i128::from(report.group.known_at.0))),
            (
                "time_evidence",
                time.map_or(Json::Null, time_selection_json),
            ),
            ("members", Json::Arr(members.into_values().collect())),
            ("ownership", Json::Arr(ownership)),
            ("result", obj(view.fields.clone())),
        ]);
        self.size = self.size.saturating_add(period.render().len());
        size_check(self.size)?;
        Ok(period)
    }

    pub(super) fn capture(
        &mut self,
        report: &NativeMultiBookConsolidation,
        specs: &[MemberSpec],
        time: Option<&fa::InstantSelection>,
        view: &ConsolidationView,
    ) -> Result<(), Fail> {
        let period = self.period(report, specs, time, view)?;
        self.periods.push(period);
        Ok(())
    }

    pub(super) fn capture_superseded(
        &mut self,
        report: &NativeMultiBookConsolidation,
        specs: &[MemberSpec],
        time: Option<&fa::InstantSelection>,
        view: &ConsolidationView,
    ) -> Result<(), Fail> {
        self.supersedes = self.period(report, specs, time, view)?;
        Ok(())
    }

    pub(super) fn finish(self, files: &Files) -> Result<(String, bool), Fail> {
        let bytes = obj(vec![
            ("format", s(FORMAT)),
            ("group_book_id", s(self.group.to_hex())),
            ("periods", Json::Arr(self.periods)),
            ("supersedes", self.supersedes),
        ])
        .render()
        .into_bytes();
        size_check(bytes.len())?;
        let verified = match self.target {
            Target::Export(path) => {
                write_review_file(files, path, &bytes)?;
                false
            }
            Target::Replay(original) => {
                if bytes != original {
                    return Err(mismatch(
                        "recomputation from the retained source books changed the reviewed inputs or results",
                    ));
                }
                true
            }
        };
        Ok((hex(&digest(&bytes)), verified))
    }
}

fn member_json(spec: &MemberSpec, book_id: Id128, known_at: u64) -> Json {
    let mut fields = vec![
        ("entity", s(&spec.entity)),
        ("book", s(book_id.to_hex())),
        ("period", s(&spec.period)),
        ("known_at", Json::Int(i128::from(known_at))),
        (
            "mapping_version",
            Json::Int(i128::from(spec.mapping_version)),
        ),
        (
            "accounts",
            Json::Obj(
                spec.accounts
                    .iter()
                    .map(|(k, v)| (k.clone(), s(v)))
                    .collect(),
            ),
        ),
    ];
    if let Some(translation) = &spec.translation {
        fields.push(("translation", translation_json(translation)));
    }
    if !spec.intercompany.is_empty() {
        fields.push((
            "intercompany",
            Json::Arr(spec.intercompany.iter().map(pair_json).collect()),
        ));
    }
    obj(fields)
}

fn translation_json(rates: &TranslationSpec) -> Json {
    obj(vec![
        ("cta_account", s(&rates.cta_account)),
        ("closing_rate", s(hex(&rates.closing_rate.0))),
        ("average_rate", s(hex(&rates.average_rate.0))),
        (
            "historical_rates",
            Json::Arr(
                rates
                    .historical_rates
                    .iter()
                    .map(|oid| s(hex(&oid.0)))
                    .collect(),
            ),
        ),
    ])
}

fn pair_json(pair: &NativeIntercompanySelection) -> Json {
    obj(vec![
        ("pair_key", s(&pair.pair_key)),
        ("entry", s(format!("{:032x}", pair.entry.vid.0))),
        ("entry_digest", s(hex(&pair.entry.entry_digest))),
        ("leg", Json::Int(i128::from(pair.leg_ordinal))),
        ("counterparty_book_id", s(pair.counterparty_book.to_hex())),
        (
            "counterparty_entry",
            s(format!("{:032x}", pair.counterparty_entry.vid.0)),
        ),
        (
            "counterparty_entry_digest",
            s(hex(&pair.counterparty_entry.entry_digest)),
        ),
        (
            "counterparty_leg",
            Json::Int(i128::from(pair.counterparty_leg_ordinal)),
        ),
    ])
}

// Recover only the clock question and the prefix at which it was answered.
// The actual observations, identities and grades must be derived over again.
fn retained_cutoff(value: &Json) -> Result<Cutoff, Fail> {
    let expected = CommitSeq(positive_u64(value, "known_at")?);
    match value.get("time_evidence") {
        Some(Json::Null) => Ok(Cutoff::Sequence(expected)),
        Some(evidence) => {
            let Some(Json::Int(ns)) = evidence.get("requested_utc_ns") else {
                return Err(mismatch("missing retained instant"));
            };
            Ok(Cutoff::Observed {
                requested: u64::try_from(*ns).map_err(|_| mismatch("invalid retained instant"))?,
                frontier: CommitSeq(positive_u64(evidence, "frontier")?),
                expected,
            })
        }
        None => Err(mismatch("missing clock selection")),
    }
}

fn canonical_id(raw: &str) -> Result<Id128, Fail> {
    let id = parse_id128_hex(raw, "review book ID")?;
    if id.to_hex() != raw {
        return Err(usage("use lowercase 32-hex book IDs for locations", HELP));
    }
    Ok(id)
}

fn locations(files: &Files, path: &str) -> Result<BTreeMap<Id128, String>, Fail> {
    let Json::Obj(entries) = parse_json(path, &files.read_text(path)?)? else {
        return Err(usage(
            "review input must map member book IDs to local directories",
            HELP,
        ));
    };
    let mut locations = BTreeMap::new();
    for (raw, value) in entries {
        let id = canonical_id(&raw)?;
        let Some(directory) = value
            .as_str()
            .filter(|s| !s.trim().is_empty() && !s.contains('\0'))
        else {
            return Err(usage(
                "each book ID must map to a nonempty directory string",
                HELP,
            ));
        };
        if locations.insert(id, directory.to_string()).is_some() {
            return Err(usage("duplicate member location", HELP));
        }
    }
    Ok(locations)
}

pub(super) fn restore(
    bytes: &[u8],
    files: &Files,
    input: &str,
    period: &str,
    group: Id128,
) -> Result<(Input, Cutoff, Option<JournalAction>), Fail> {
    let document = std::str::from_utf8(bytes).map_err(|_| mismatch("the review is not UTF-8"))?;
    let root = parse_json("consolidation review", document)?;
    if text(&root, "format")? != FORMAT || text(&root, "group_book_id")? != group.to_hex() {
        return Err(mismatch("wrong format or group book identity"));
    }
    let periods = root
        .get("periods")
        .and_then(Json::as_arr)
        .filter(|rows| !rows.is_empty() && rows.len() <= MAX_HISTORY + 1)
        .ok_or_else(|| mismatch("invalid review history length"))?;
    let locations = locations(files, input)?;
    let mut used = BTreeSet::new();
    let mut restore_period = |row: &Json| -> Result<HistoricalPeriod, Fail> {
        let code = text(row, "period")?;
        let mut members = parse_members(row, None)?;
        let sources = row
            .get("result")
            .and_then(|result| result.get("member_sources"))
            .and_then(Json::as_arr)
            .filter(|rows| rows.len() == members.len())
            .ok_or_else(|| mismatch("incomplete reviewed member sources"))?;
        let mut selections = BTreeMap::new();
        for source in sources {
            let id = canonical_id(text(source, "book_id")?)?;
            if selections.insert(id, retained_cutoff(source)?).is_some() {
                return Err(mismatch("duplicate member source"));
            }
        }
        for member in &mut members {
            // 'book' in this format is always an identity. Replace it with
            // a caller-specified path before any directory can be examined.
            let id = canonical_id(&member.directory)?;
            member.directory = locations
                .get(&id)
                .ok_or_else(|| usage(format!("missing location for book {}", id.to_hex()), HELP))?
                .clone();
            used.insert(id);
            member.expected_book = Some(id);
            member.known_at = selections
                .remove(&id)
                .ok_or_else(|| mismatch("missing reviewed source"))?;
        }
        Ok(HistoricalPeriod {
            period: code.to_string(),
            known_at: retained_cutoff(row)?,
            members,
            selection: group_selection(row)?,
        })
    };
    let mut history = periods
        .iter()
        .map(&mut restore_period)
        .collect::<Result<Vec<_>, _>>()?;
    let mut seen = BTreeSet::new();
    if history.iter().any(|row| !seen.insert(&row.period)) {
        return Err(mismatch("duplicate group period"));
    }
    // A review may request a read-only preview or re-verify an existing
    // document. No field in the file can cause retention or any other write.
    let journal = periods
        .last()
        .and_then(|row| row.get("result"))
        .and_then(|result| result.get("elimination_journal"));
    let action = match journal {
        Some(Json::Null) => None,
        Some(value) => match value.get("document") {
            Some(Json::Null) => Some(JournalAction::Preview),
            Some(Json::Str(oid)) => Some(JournalAction::Verify(Oid(parse_digest(
                oid,
                "Workpaper OID",
            )?))),
            _ => return Err(mismatch("missing elimination document selection")),
        },
        None => return Err(mismatch("missing elimination selection")),
    };
    let supersedes = match root.get("supersedes") {
        Some(Json::Null) => None,
        Some(row) if action.is_some() && text(row, "period")? == period => {
            let old = restore_period(row)?;
            let result = row
                .get("result")
                .ok_or_else(|| mismatch("missing superseded result"))?;
            let digest = parse_digest(text(result, "run_digest")?, "superseded run digest")?;
            Some((old, Oid(digest)))
        }
        _ => return Err(mismatch("invalid superseded run")),
    };
    if used.len() != locations.len() {
        return Err(usage("location map includes an unreviewed book", HELP));
    }
    let current = history
        .pop()
        .ok_or_else(|| mismatch("missing current period"))?;
    if current.period != period {
        return Err(usage("--period must match the reviewed group period", HELP));
    }
    Ok((
        Input {
            members: current.members,
            history,
            selection: current.selection,
            supersedes,
        },
        current.known_at,
        action,
    ))
}
