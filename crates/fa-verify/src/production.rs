//! Independent offline verification of FRE 902(11) business-records
//! certification templates and their recomputable fact counts (`fa-r8zg.46`).
//!
//! Producer (`fa-notary::production`) and verifier (`fa-verify::production`)
//! share no code: both independently implement the `fa:fre-902-11-counts:v1`
//! canonical wire format, BLAKE3 domain hashing, delay-bucket arithmetic,
//! weakness classification, and Markdown fact-table parsing.
//!
//! No-claim boundary (plan §13.4): this module checks only that the counts,
//! the schedule, the custody table and the list of weaknesses a certification
//! states are the ones a bundle's own records give. It never asserts legal
//! admissibility; counsel and the named records custodian decide.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::blake3::{hash_parts, hex};
use crate::bundle::{BundleCheck, Grade, Manifest, civil};
use crate::codec::{DecodeError, Reader, Reason};

pub const FRE_902_11_DOMAIN: &[u8] = b"fa:fre-902-11:v1";
pub const FRE_902_11_COUNTS_FORMAT: &[u8] = b"fa:fre-902-11-counts:v1";
pub const FRE_902_11_COUNTS_DOMAIN: &[u8] = b"fa:fre-902-11-counts:v1";
pub const DEFAULT_LATE_DELAY_DAYS: i64 = 30;
const NANOS_PER_DAY: u64 = 86_400_000_000_000;

/// Recomputable summary counts carried by an FRE 902(11) template.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fre90211Counts {
    pub total_entries: u64,
    pub disclosed_entries: u64,
    pub privileged_withheld_entries: u64,
    pub delay_before_effective_date: u64,
    pub delay_within_1_day: u64,
    pub delay_2_to_7_days: u64,
    pub delay_8_to_30_days: u64,
    pub delay_over_30_days: u64,
    pub no_clock_evidence: u64,
    pub principal_person: u64,
    pub principal_system: u64,
    pub principal_agent: u64,
    pub principal_unknown_kind: u64,
    pub weak_late_entries: u64,
    pub weak_agent_made_entries: u64,
    pub weak_manual_assertion_entries: u64,
    pub weak_migrated_entries: u64,
    pub custody_receipt_count: u64,
}

impl Fre90211Counts {
    /// Canonical `fa:fre-902-11-counts:v1` encoding (independent copy of the
    /// specification).
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + FRE_902_11_COUNTS_FORMAT.len() + 18 * 8);
        out.extend_from_slice(&(FRE_902_11_COUNTS_FORMAT.len() as u32).to_le_bytes());
        out.extend_from_slice(FRE_902_11_COUNTS_FORMAT);
        for v in self.values() {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    /// The counts in the order the encoding and the printed table hold them.
    fn values(&self) -> [u64; 18] {
        [
            self.total_entries,
            self.disclosed_entries,
            self.privileged_withheld_entries,
            self.delay_before_effective_date,
            self.delay_within_1_day,
            self.delay_2_to_7_days,
            self.delay_8_to_30_days,
            self.delay_over_30_days,
            self.no_clock_evidence,
            self.principal_person,
            self.principal_system,
            self.principal_agent,
            self.principal_unknown_kind,
            self.weak_late_entries,
            self.weak_agent_made_entries,
            self.weak_manual_assertion_entries,
            self.weak_migrated_entries,
            self.custody_receipt_count,
        ]
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let magic = r.bytes(64, "fre902_11_counts.format")?;
        if magic != FRE_902_11_COUNTS_FORMAT {
            return Err(r.error(
                "fre902_11_counts.format",
                Reason::BadTag(magic.first().copied().unwrap_or(0)),
            ));
        }
        let counts = Self {
            total_entries: r.u64("fre902_11_counts.total_entries")?,
            disclosed_entries: r.u64("fre902_11_counts.disclosed_entries")?,
            privileged_withheld_entries: r.u64("fre902_11_counts.privileged_withheld_entries")?,
            delay_before_effective_date: r.u64("fre902_11_counts.delay_before_effective_date")?,
            delay_within_1_day: r.u64("fre902_11_counts.delay_within_1_day")?,
            delay_2_to_7_days: r.u64("fre902_11_counts.delay_2_to_7_days")?,
            delay_8_to_30_days: r.u64("fre902_11_counts.delay_8_to_30_days")?,
            delay_over_30_days: r.u64("fre902_11_counts.delay_over_30_days")?,
            no_clock_evidence: r.u64("fre902_11_counts.no_clock_evidence")?,
            principal_person: r.u64("fre902_11_counts.principal_person")?,
            principal_system: r.u64("fre902_11_counts.principal_system")?,
            principal_agent: r.u64("fre902_11_counts.principal_agent")?,
            principal_unknown_kind: r.u64("fre902_11_counts.principal_unknown_kind")?,
            weak_late_entries: r.u64("fre902_11_counts.weak_late_entries")?,
            weak_agent_made_entries: r.u64("fre902_11_counts.weak_agent_made_entries")?,
            weak_manual_assertion_entries: r
                .u64("fre902_11_counts.weak_manual_assertion_entries")?,
            weak_migrated_entries: r.u64("fre902_11_counts.weak_migrated_entries")?,
            custody_receipt_count: r.u64("fre902_11_counts.custody_receipt_count")?,
        };
        r.finish("fre902_11_counts")?;
        Ok(counts)
    }

    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        hash_parts(FRE_902_11_COUNTS_DOMAIN, &[&self.canonical_bytes()])
    }

    /// Check internal arithmetic invariants of a count table.
    pub fn check_internal_invariants(&self) -> Result<(), Fre90211Error> {
        let mut mismatches = Vec::new();
        if self
            .disclosed_entries
            .checked_add(self.privileged_withheld_entries)
            != Some(self.total_entries)
        {
            mismatches.push(format!(
                "total_entries ({}) != disclosed_entries ({}) + privileged_withheld_entries ({})",
                self.total_entries, self.disclosed_entries, self.privileged_withheld_entries
            ));
        }
        let delay_sum = self
            .delay_before_effective_date
            .saturating_add(self.delay_within_1_day)
            .saturating_add(self.delay_2_to_7_days)
            .saturating_add(self.delay_8_to_30_days)
            .saturating_add(self.delay_over_30_days)
            .saturating_add(self.no_clock_evidence);
        if delay_sum != self.disclosed_entries {
            mismatches.push(format!(
                "delay buckets sum ({delay_sum}) != disclosed_entries ({})",
                self.disclosed_entries
            ));
        }
        let principal_sum = self
            .principal_person
            .saturating_add(self.principal_system)
            .saturating_add(self.principal_agent)
            .saturating_add(self.principal_unknown_kind);
        if principal_sum != self.disclosed_entries {
            mismatches.push(format!(
                "principal kind buckets sum ({principal_sum}) != disclosed_entries ({})",
                self.disclosed_entries
            ));
        }
        if self.weak_late_entries != self.delay_over_30_days {
            mismatches.push(format!(
                "weak_late_entries ({}) != delay_over_30_days ({})",
                self.weak_late_entries, self.delay_over_30_days
            ));
        }
        if self.weak_agent_made_entries != self.principal_agent {
            mismatches.push(format!(
                "weak_agent_made_entries ({}) != principal_agent ({})",
                self.weak_agent_made_entries, self.principal_agent
            ));
        }
        if mismatches.is_empty() {
            Ok(())
        } else {
            Err(Fre90211Error::InconsistentCounts(mismatches))
        }
    }

    /// Field-by-field differences between `self` (declared) and `recomputed`.
    #[must_use]
    pub fn diff(&self, recomputed: &Self) -> Vec<String> {
        let mut diffs = Vec::new();
        let pairs: [(&str, u64, u64); 18] = [
            (
                "total_entries",
                self.total_entries,
                recomputed.total_entries,
            ),
            (
                "disclosed_entries",
                self.disclosed_entries,
                recomputed.disclosed_entries,
            ),
            (
                "privileged_withheld_entries",
                self.privileged_withheld_entries,
                recomputed.privileged_withheld_entries,
            ),
            (
                "delay_before_effective_date",
                self.delay_before_effective_date,
                recomputed.delay_before_effective_date,
            ),
            (
                "delay_within_1_day",
                self.delay_within_1_day,
                recomputed.delay_within_1_day,
            ),
            (
                "delay_2_to_7_days",
                self.delay_2_to_7_days,
                recomputed.delay_2_to_7_days,
            ),
            (
                "delay_8_to_30_days",
                self.delay_8_to_30_days,
                recomputed.delay_8_to_30_days,
            ),
            (
                "delay_over_30_days",
                self.delay_over_30_days,
                recomputed.delay_over_30_days,
            ),
            (
                "no_clock_evidence",
                self.no_clock_evidence,
                recomputed.no_clock_evidence,
            ),
            (
                "principal_person",
                self.principal_person,
                recomputed.principal_person,
            ),
            (
                "principal_system",
                self.principal_system,
                recomputed.principal_system,
            ),
            (
                "principal_agent",
                self.principal_agent,
                recomputed.principal_agent,
            ),
            (
                "principal_unknown_kind",
                self.principal_unknown_kind,
                recomputed.principal_unknown_kind,
            ),
            (
                "weak_late_entries",
                self.weak_late_entries,
                recomputed.weak_late_entries,
            ),
            (
                "weak_agent_made_entries",
                self.weak_agent_made_entries,
                recomputed.weak_agent_made_entries,
            ),
            (
                "weak_manual_assertion_entries",
                self.weak_manual_assertion_entries,
                recomputed.weak_manual_assertion_entries,
            ),
            (
                "weak_migrated_entries",
                self.weak_migrated_entries,
                recomputed.weak_migrated_entries,
            ),
            (
                "custody_receipt_count",
                self.custody_receipt_count,
                recomputed.custody_receipt_count,
            ),
        ];
        for (name, a, b) in pairs {
            if a != b {
                diffs.push(format!("{name}: declared {a} != recomputed {b}"));
            }
        }
        diffs
    }
}

/// Principal kind registered in the journal, or `Unknown` when unregistered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrincipalKind {
    Person,
    System,
    Agent,
    Unknown,
}

/// A clock record (`TimeTick`) of the bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockTickInput {
    pub leaf_index: u64,
    pub commit_seq: u64,
    pub observed_utc_ns: u64,
}

/// The legacy system a migrated entry came from, and the recording time that
/// system claims, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationInput {
    pub source_system: String,
    pub claimed_recorded_at_ns: Option<i64>,
}

/// What an accounting entry of the bundle, and the records about it, say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryFactInput {
    pub leaf_index: u64,
    /// The entry's identity, or `None` when its record does not determine it.
    pub entry_vid: Option<u128>,
    pub recorded_seq: u64,
    pub effective_day: Option<i32>,
    pub principal_vid: u128,
    pub session_vid: Option<u128>,
    /// The reason code of each `ManualAssertion` on the entry, in leaf order.
    pub assertion_reasons: Vec<u16>,
    pub migration: Option<MigrationInput>,
    /// In the order of the entry's evidence list, repeats kept.
    pub cited_document_oids: Vec<[u8; 32]>,
}

/// A custody event of the bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyEventInput {
    pub leaf_index: u64,
    pub event_vid: u128,
    pub document_oid: [u8; 32],
    pub commit_seq: u64,
    /// `ImportReceipt` or `CustodyTransfer`.
    pub kind: &'static str,
    pub detail: String,
}

/// The records of a format 1.6 bundle that say how its accounting entries
/// were recorded. Every list ascends by leaf index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordingFacts {
    pub entries: Vec<EntryFactInput>,
    /// The clock records their source's monotonic clock corroborated. The
    /// journal takes no time from any other, and neither does this module.
    pub clock_ticks: Vec<ClockTickInput>,
    pub principal_kinds: BTreeMap<u128, PrincipalKind>,
    pub custody_events: Vec<CustodyEventInput>,
    /// The documents the bundle names as withheld in full. An entry that
    /// cites one is counted and otherwise left out of a certification.
    pub withheld_documents: BTreeSet<[u8; 32]>,
}

impl RecordingFacts {
    fn cites_withheld(&self, entry: &EntryFactInput) -> bool {
        entry
            .cited_document_oids
            .iter()
            .any(|document| self.withheld_documents.contains(document))
    }

    /// The entries that cite no withheld document.
    fn disclosed(&self) -> impl Iterator<Item = &EntryFactInput> {
        self.entries
            .iter()
            .filter(|entry| !self.cites_withheld(entry))
    }

    /// The custody events of the documents that disclosed entries cite.
    fn custody_of_disclosed(&self) -> Vec<&CustodyEventInput> {
        let cited: BTreeSet<&[u8; 32]> = self
            .disclosed()
            .flat_map(|entry| &entry.cited_document_oids)
            .collect();
        self.custody_events
            .iter()
            .filter(|event| cited.contains(&event.document_oid))
            .collect()
    }

    fn principal_kind(&self, entry: &EntryFactInput) -> PrincipalKind {
        self.principal_kinds
            .get(&entry.principal_vid)
            .copied()
            .unwrap_or(PrincipalKind::Unknown)
    }

    /// When `entry` was recorded, as far as the clock records say.
    fn timing(&self, entry: &EntryFactInput) -> Timing {
        let ticks = &self.clock_ticks;
        let after = ticks.partition_point(|tick| tick.commit_seq <= entry.recorded_seq);
        let from = ticks.partition_point(|tick| tick.commit_seq < entry.recorded_seq);
        let lower = after.checked_sub(1).and_then(|i| ticks.get(i)).copied();
        let upper = ticks.get(from).copied();
        let delay_days = entry.effective_day.and_then(|effective| {
            let since = |tick: &ClockTickInput| i64::from(tick.day()) - i64::from(effective);
            match (&lower, &upper) {
                // Clock records that run backwards bound nothing.
                (Some(lower), Some(upper)) if lower.day() > upper.day() => None,
                (_, Some(upper)) => Some(since(upper)),
                // Recorded at or after `lower`: that can prove an entry late,
                // never timely.
                (Some(lower), None) => {
                    Some(since(lower)).filter(|days| *days > DEFAULT_LATE_DELAY_DAYS)
                }
                (None, None) => None,
            }
        });
        Timing {
            lower,
            upper,
            delay_days,
        }
    }
}

impl ClockTickInput {
    /// The day it observed. A `u64` of nanoseconds holds 213,503 days.
    fn day(&self) -> i32 {
        i32::try_from(self.observed_utc_ns / NANOS_PER_DAY).unwrap_or(i32::MAX)
    }
}

/// The nearest clock record on each side of an entry and, where they settle
/// it, the days from its effective date to its recording.
struct Timing {
    lower: Option<ClockTickInput>,
    upper: Option<ClockTickInput>,
    delay_days: Option<i64>,
}

/// Why an FRE 902(11) certification template failed offline verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fre90211Error {
    Decode(DecodeError),
    TemplateFormat(String),
    CountsDigestMismatch {
        declared_hex: String,
        recomputed_hex: String,
    },
    TemplateCountsMismatch(Vec<String>),
    RecomputedCountsMismatch(Vec<String>),
    InconsistentCounts(Vec<String>),
}

impl From<DecodeError> for Fre90211Error {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

impl fmt::Display for Fre90211Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(e) => write!(f, "FRE 902(11) counts decode failed: {e}"),
            Self::TemplateFormat(msg) => write!(f, "FRE 902(11) template format error: {msg}"),
            Self::CountsDigestMismatch {
                declared_hex,
                recomputed_hex,
            } => write!(
                f,
                "FRE 902(11) counts digest mismatch: declared {declared_hex} != recomputed {recomputed_hex}"
            ),
            Self::TemplateCountsMismatch(diffs) => write!(
                f,
                "FRE 902(11) template counts differ from binary counts: {}",
                diffs.join("; ")
            ),
            Self::RecomputedCountsMismatch(diffs) => write!(
                f,
                "FRE 902(11) declared counts differ from independently recomputed counts: {}",
                diffs.join("; ")
            ),
            Self::InconsistentCounts(issues) => write!(
                f,
                "FRE 902(11) counts violate internal arithmetic invariants: {}",
                issues.join("; ")
            ),
        }
    }
}

impl std::error::Error for Fre90211Error {}

/// Verified FRE 902(11) certification counts and digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedFre90211 {
    pub counts: Fre90211Counts,
    pub counts_digest: [u8; 32],
    pub template_digest: [u8; 32],
}

/// Recompute `Fre90211Counts` from the bundle's own records. An entry that
/// cites a withheld document is counted and otherwise left out.
#[must_use]
pub fn recompute_fre_902_11_counts(facts: &RecordingFacts) -> Fre90211Counts {
    let mut counts = Fre90211Counts {
        total_entries: facts.entries.len() as u64,
        custody_receipt_count: facts.custody_of_disclosed().len() as u64,
        ..Fre90211Counts::default()
    };
    for entry in facts.disclosed() {
        counts.disclosed_entries += 1;
        match facts.timing(entry).delay_days {
            None => counts.no_clock_evidence += 1,
            Some(..=-1) => counts.delay_before_effective_date += 1,
            Some(0..=1) => counts.delay_within_1_day += 1,
            Some(2..=7) => counts.delay_2_to_7_days += 1,
            Some(8..=DEFAULT_LATE_DELAY_DAYS) => counts.delay_8_to_30_days += 1,
            Some(_) => {
                counts.delay_over_30_days += 1;
                counts.weak_late_entries += 1;
            }
        }
        match facts.principal_kind(entry) {
            PrincipalKind::Person => counts.principal_person += 1,
            PrincipalKind::System => counts.principal_system += 1,
            PrincipalKind::Agent => {
                counts.principal_agent += 1;
                counts.weak_agent_made_entries += 1;
            }
            PrincipalKind::Unknown => counts.principal_unknown_kind += 1,
        }
        counts.weak_manual_assertion_entries += u64::from(!entry.assertion_reasons.is_empty());
        counts.weak_migrated_entries += u64::from(entry.migration.is_some());
    }
    counts.privileged_withheld_entries = counts.total_entries - counts.disclosed_entries;
    counts
}

/// Parse the 18-row Markdown fact counts table and the declared
/// `FRE 902(11) Counts Digest` hex line from `template_md`.
pub fn parse_fre_902_11_template(
    template_md: &str,
) -> Result<(Fre90211Counts, String), Fre90211Error> {
    const DIGEST_PREFIX: &str = "- **FRE 902(11) Counts Digest (`fa:fre-902-11-counts:v1`):** `";

    let mut declared_digest_hex: Option<String> = None;
    let mut rows: BTreeMap<&str, u64> = BTreeMap::new();

    for line in template_md.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(DIGEST_PREFIX)
            && let Some(hex_str) = rest.strip_suffix('`')
        {
            if hex_str.len() != 64 || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Fre90211Error::TemplateFormat(
                    "counts digest is not a 64-character lowercase hex digest".into(),
                ));
            }
            if declared_digest_hex
                .replace(hex_str.to_ascii_lowercase())
                .is_some()
            {
                return Err(Fre90211Error::TemplateFormat(
                    "the counts digest is stated twice (duplicate line)".into(),
                ));
            }
            continue;
        }
        if let Some(inner) = trimmed.strip_prefix('|').and_then(|s| s.strip_suffix('|')) {
            let mut parts = inner.split('|');
            if let (Some(metric), Some(val), None) = (parts.next(), parts.next(), parts.next()) {
                let metric = metric.trim();
                let val = val.trim();
                if let Ok(n) = val.parse::<u64>()
                    && rows.insert(metric, n).is_some()
                {
                    return Err(Fre90211Error::TemplateFormat(format!(
                        "duplicate counts table row `{metric}`"
                    )));
                }
            }
        }
    }

    let declared_digest_hex = declared_digest_hex.ok_or_else(|| {
        Fre90211Error::TemplateFormat("missing FRE 902(11) Counts Digest header line".into())
    })?;

    let get = |label: &str| -> Result<u64, Fre90211Error> {
        rows.get(label).copied().ok_or_else(|| {
            Fre90211Error::TemplateFormat(format!("missing required counts table row `{label}`"))
        })
    };

    let counts = Fre90211Counts {
        total_entries: get("Total in-scope entries")?,
        disclosed_entries: get("Disclosed entries")?,
        privileged_withheld_entries: get("Privileged entries withheld")?,
        delay_before_effective_date: get("Recorded before effective date")?,
        delay_within_1_day: get("Recorded within 1 day of effective date")?,
        delay_2_to_7_days: get("Recorded 2–7 days after effective date")?,
        delay_8_to_30_days: get("Recorded 8–30 days after effective date")?,
        delay_over_30_days: get("Recorded more than 30 days after effective date")?,
        no_clock_evidence: get("No clock evidence (delay unknown)")?,
        principal_person: get("Principal kind: person")?,
        principal_system: get("Principal kind: system")?,
        principal_agent: get("Principal kind: agent")?,
        principal_unknown_kind: get("Principal kind: unknown kind")?,
        weak_late_entries: get("Weak items: late recording (>30 days)")?,
        weak_agent_made_entries: get("Weak items: agent-made")?,
        weak_manual_assertion_entries: get("Weak items: manual assertion")?,
        weak_migrated_entries: get("Weak items: migrated (original recording time claimed only)")?,
        custody_receipt_count: get("Custody events of cited documents")?,
    };

    Ok((counts, declared_digest_hex))
}

/// Verify an FRE 902(11) certification template and optional canonical binary
/// counts payload against independently recomputed `expected_counts`.
///
/// Refuses:
/// 1. Malformed template or binary counts bytes.
/// 2. Any discrepancy between the Markdown table rows and the declared counts
///    digest.
/// 3. Any discrepancy between `declared_counts_bytes` and the Markdown table.
/// 4. Any violation of internal count invariants.
/// 5. Any discrepancy between the declared counts and `expected_counts`
///    recomputed from the authenticated bundle records.
pub fn verify_fre_902_11_template(
    template_md: &str,
    declared_counts_bytes: Option<&[u8]>,
    expected_counts: &Fre90211Counts,
) -> Result<VerifiedFre90211, Fre90211Error> {
    let (md_counts, declared_digest_hex) = parse_fre_902_11_template(template_md)?;
    let md_digest = md_counts.digest();
    let md_digest_hex = hex(&md_digest);
    if md_digest_hex != declared_digest_hex {
        return Err(Fre90211Error::CountsDigestMismatch {
            declared_hex: declared_digest_hex,
            recomputed_hex: md_digest_hex,
        });
    }

    if let Some(bytes) = declared_counts_bytes {
        let bin_counts = Fre90211Counts::decode(bytes)?;
        let bin_diffs = md_counts.diff(&bin_counts);
        if !bin_diffs.is_empty() {
            return Err(Fre90211Error::TemplateCountsMismatch(bin_diffs));
        }
    }

    md_counts.check_internal_invariants()?;

    let diffs = md_counts.diff(expected_counts);
    if !diffs.is_empty() {
        return Err(Fre90211Error::RecomputedCountsMismatch(diffs));
    }

    Ok(VerifiedFre90211 {
        counts: md_counts,
        counts_digest: md_digest,
        template_digest: hash_parts(FRE_902_11_DOMAIN, &[template_md.as_bytes()]),
    })
}

const COUNTS_HEAD: [&str; 3] = [
    "## 2. Recorded Fact Counts (Recomputable Offline)",
    "| Metric | Count |",
    "| :--- | ---: |",
];
const SCHEDULE_HEAD: [&str; 4] = [
    "## 3. Journaled Facts Supporting Rule 803(6)",
    "### 3(A). Per-Entry Recording, Clock Bounds, Principal, Session, and Information Sources",
    "| Leaf | Entry VID | Effective Date | Recorded Seq | Bounding Clock Evidence | Delay | Principal (Kind) | Session | Source Documents & Grades |",
    "| ---: | :--- | :--- | ---: | :--- | ---: | :--- | :--- | :--- |",
];
const SCHEDULE_EMPTY: &str = "| *(none)* | *(none)* | *(none)* | *(none)* | *(none)* | *(none)* | *(none)* | *(none)* | *(none)* |";
const CUSTODY_HEAD: [&str; 3] = [
    "### 3(B). Custody Events",
    "| Event VID | Document OID | Commit Seq | Event |",
    "| :--- | :--- | ---: | :--- |",
];
const CUSTODY_EMPTY: &str = "| *(none)* | *(none)* | *(none)* | *(none)* |";
const WEAK_HEAD: &str = "## 4. Weaknesses Requiring Custodian and Counsel Review Before Signing";
const WEAK_EMPTY: &str = "- *(no late, agent-made, manual-assertion, or migrated entries detected among disclosed entries)*";
const WITHHELD_NOTE: &str = "> **Privileged Records Withheld:** ";

/// The counts table's rows, in the order of [`Fre90211Counts::values`].
const COUNT_LABELS: [&str; 18] = [
    "Total in-scope entries",
    "Disclosed entries",
    "Privileged entries withheld",
    "Recorded before effective date",
    "Recorded within 1 day of effective date",
    "Recorded 2–7 days after effective date",
    "Recorded 8–30 days after effective date",
    "Recorded more than 30 days after effective date",
    "No clock evidence (delay unknown)",
    "Principal kind: person",
    "Principal kind: system",
    "Principal kind: agent",
    "Principal kind: unknown kind",
    "Weak items: late recording (>30 days)",
    "Weak items: agent-made",
    "Weak items: manual assertion",
    "Weak items: migrated (original recording time claimed only)",
    "Custody events of cited documents",
];

/// Every way a certification can name a document's grade.
const GRADE_LABELS: [&str; 8] = [
    "ThirdPartySigned",
    "Connector",
    "HumanUpload",
    "AgentUpload",
    "Generated",
    "UnknownGrade",
    "RedactedView",
    "Unproduced/Withheld",
];

/// Judge an FRE 902(11) certification against the bundle it certifies.
///
/// `facts` are what the bundle's own records say
/// ([`crate::BundleReport::recording`]). Every line of sections 2, 3 and 4
/// must be the line those records give, in order, with nothing added or left
/// out. The entries left out of the schedule are the ones that cite a document
/// the bundle, not the page, names as withheld. The certification must name
/// this bundle, its book, branch, journal prefix and checkpoint.
///
/// Taken as stated: a document's grade, and the VID of an entry whose record
/// does not determine it. Not judged: the matter, the wording status, and the
/// rest of the text around sections 2 to 4, which counsel may reword and a
/// custodian completes: it may contradict those sections, and only may not
/// hold what could hide them (an angle bracket, a code block, a bare carriage
/// return). Nor whether a privilege covers a withheld document. A
/// bundle cannot show that the journal holds no nearer clock record, newer
/// registration, further assertion or further custody event than it carries:
/// that rests on the signed production receipt.
#[must_use]
pub fn verify_fre_902_11_certification(
    certification_md: &str,
    manifest: &Manifest,
    bundle_digest: &[u8; 32],
    facts: &RecordingFacts,
) -> Vec<BundleCheck> {
    let check = |check: &'static str, subject: String, grade: Grade| BundleCheck {
        check,
        scope: "fre_902_11",
        subject,
        grade,
    };
    let mut checks = vec![check(
        "certification_identity",
        "the certification names this bundle, its book, branch, journal prefix and checkpoint; its matter and wording are not judged"
            .to_string(),
        identity_grade(certification_md, manifest, bundle_digest),
    )];

    let stated = match Sections::read(certification_md) {
        Ok(stated) => stated,
        Err(why) => {
            checks.push(check(
                "certification_schedule",
                "sections 2 to 4 of the certification".to_string(),
                Grade::Fail(why),
            ));
            for unread in [
                "certification_withheld",
                "certification_counts",
                "certification_custody",
                "certification_weaknesses",
            ] {
                checks.push(check(
                    unread,
                    "sections 2 to 4 of the certification".to_string(),
                    Grade::Unrun("the certification's sections could not be read".to_string()),
                ));
            }
            return checks;
        }
    };

    let left_out: Vec<u64> = facts
        .entries
        .iter()
        .filter(|entry| facts.cites_withheld(entry))
        .map(|entry| entry.leaf_index)
        .collect();
    checks.push(check(
        "certification_withheld",
        if left_out.is_empty() {
            "the bundle names no document as withheld, and no entry is left out of the schedule"
                .to_string()
        } else {
            format!(
                "{} entries cite a document the bundle names as withheld in full and are left out of the schedule ({}); whether a privilege covers the document is not judged",
                left_out.len(),
                leaves(&left_out),
            )
        },
        same_lines(&stated.withheld, &withheld_note(facts, left_out.len())),
    ));

    let counts = recompute_fre_902_11_counts(facts);
    checks.push(check(
        "certification_counts",
        format!(
            "section 2: {} entries, {} of them disclosed",
            counts.total_entries, counts.disclosed_entries
        ),
        match verify_fre_902_11_template(certification_md, None, &counts) {
            Ok(_) => same_lines(&stated.counts, &counts_table(&counts)),
            Err(why) => Grade::Fail(why.to_string()),
        },
    ));

    let unidentified: Vec<u64> = facts
        .disclosed()
        .filter(|entry| entry.entry_vid.is_none())
        .map(|entry| entry.leaf_index)
        .collect();
    let mut subject = format!(
        "section 3(A): one row for each of the {} disclosed entries; the documents' grades are as stated",
        counts.disclosed_entries
    );
    if !unidentified.is_empty() {
        subject.push_str(&format!(
            ", as is the entry VID where the entry's record does not determine it ({})",
            leaves(&unidentified),
        ));
    }
    let schedule = expected_schedule(&stated.schedule, facts);
    let schedule_grade = match &schedule {
        Ok((lines, _)) => same_lines(&stated.schedule, lines),
        Err(why) => Grade::Fail(why.clone()),
    };
    let names = schedule
        .ok()
        .filter(|_| matches!(schedule_grade, Grade::Pass))
        .map(|(_, names)| names);
    checks.push(check("certification_schedule", subject, schedule_grade));

    checks.push(check(
        "certification_custody",
        format!(
            "section 3(B): the {} custody events of the documents disclosed entries cite",
            counts.custody_receipt_count
        ),
        same_lines(&stated.custody, &custody_table(facts)),
    ));

    checks.push(check(
        "certification_weaknesses",
        "section 4: every disclosed entry that is late, agent-made, asserted or migrated, with each reason"
            .to_string(),
        names.map_or_else(
            || {
                Grade::Unrun(
                    "section 4 names entries by the schedule, which did not verify".to_string(),
                )
            },
            |names| same_lines(&stated.weaknesses, &weakness_lines(facts, &names)),
        ),
    ));
    checks
}

/// Every line of a certification's sections 2 to 4, headings included and
/// blank ones left out.
struct Sections<'a> {
    counts: Vec<&'a str>,
    /// Section 3 up to 3(B), less the note below.
    schedule: Vec<&'a str>,
    /// The note of withheld records, which can only end section 3(A).
    withheld: Vec<&'a str>,
    custody: Vec<&'a str>,
    weaknesses: Vec<&'a str>,
}

impl<'a> Sections<'a> {
    fn read(certification_md: &'a str) -> Result<Self, String> {
        let lines: Vec<&str> = certification_md.lines().map(str::trim_end).collect();
        // A displayed heading keeps neither the count of its `#` nor the
        // spaces after them, so `##  4.` and `# 4.` are section 4 as well.
        let title = |line: &'a str| {
            let line = line.trim_start();
            line.starts_with('#')
                .then(|| line.trim_start_matches('#').trim_start())
        };
        let at = |heading: &str| {
            let number = heading.trim_start_matches('#').trim_start();
            let mut found = (0..lines.len())
                .filter(|i| title(lines[*i]).is_some_and(|text| text.starts_with(number)));
            match (found.next(), found.next()) {
                (Some(i), None) => Ok(i),
                (None, _) => Err(format!("the certification has no section `{heading}`")),
                (Some(_), Some(_)) => Err(format!(
                    "the certification has section `{heading}` more than once"
                )),
            }
        };
        let starts = [
            at("## 2.")?,
            at("## 3.")?,
            at("### 3(B).")?,
            at("## 4.")?,
            at("## 5.")?,
        ];
        if !starts.is_sorted() {
            return Err("the certification's sections 2 to 5 are out of order".to_string());
        }
        let [counts, schedule, custody, weaknesses, statements] = starts;
        // The text around the facts is free, but not to change how they
        // display: an open comment, element or code block would hide them. A
        // lone carriage return starts a new line on display and none here.
        if let Some(line) = lines[..counts]
            .iter()
            .chain(&lines[statements..])
            .find(|line| {
                let text = line.trim_start();
                text.contains(['<', '\r']) || text.starts_with("```") || text.starts_with("~~~")
            })
        {
            return Err(format!(
                "the text around sections 2 to 4 holds an angle bracket, a code block or a bare carriage return, which can hide them when the page is displayed: {}",
                shown(line)
            ));
        }
        let filled = |from: usize, to: usize| -> Vec<&'a str> {
            lines[from..to]
                .iter()
                .copied()
                .filter(|line| !line.is_empty())
                .collect()
        };
        let counts = filled(counts, schedule);
        let mut schedule = filled(schedule, custody);
        let withheld = schedule
            .pop_if(|line| line.starts_with(WITHHELD_NOTE))
            .into_iter()
            .collect();
        Ok(Self {
            counts,
            schedule,
            withheld,
            custody: filled(custody, weaknesses),
            weaknesses: filled(weaknesses, statements),
        })
    }
}

fn identity_grade(certification_md: &str, manifest: &Manifest, bundle_digest: &[u8; 32]) -> Grade {
    let expected = [
        ("Book ID:", hex(&manifest.book_id)),
        ("Branch ID:", hex(&manifest.branch_id)),
        (
            "Journal Prefix Through Sequence:",
            manifest.through_seq.to_string(),
        ),
        (
            "Transparency Checkpoint OID:",
            hex(&manifest.checkpoint_oid),
        ),
        (
            "Evidence Bundle Digest (`fa:bundle:v1`):",
            hex(bundle_digest),
        ),
    ];
    for (label, value) in expected {
        let start = format!("- **{label}** ");
        let mut stated = certification_md
            .lines()
            .filter_map(|line| line.trim_end().strip_prefix(start.as_str()));
        let expected = format!("`{value}`");
        match (stated.next(), stated.next()) {
            (Some(one), None) if one == expected => {}
            (Some(one), None) => {
                return Grade::Fail(format!(
                    "the certification states {label} {}; the bundle's is {expected}",
                    shown(one)
                ));
            }
            (None, _) => return Grade::Fail(format!("the certification does not state {label}")),
            (Some(_), Some(_)) => {
                return Grade::Fail(format!("the certification states {label} more than once"));
            }
        }
    }
    Grade::Pass
}

/// The note that ends section 3(A) when entries are left out of it.
fn withheld_note(facts: &RecordingFacts, left_out: usize) -> Vec<String> {
    if left_out == 0 {
        return Vec::new();
    }
    let documents: Vec<String> = facts
        .withheld_documents
        .iter()
        .map(|document| format!("`{}`", hex(document)))
        .collect();
    vec![format!(
        "{WITHHELD_NOTE}`{left_out}` entries cite a document withheld in full and are left out of the schedule above. The Privilege Log lists each such document: {}.",
        documents.join(", "),
    )]
}

fn counts_table(counts: &Fre90211Counts) -> Vec<String> {
    let mut lines: Vec<String> = COUNTS_HEAD.iter().map(ToString::to_string).collect();
    lines.extend(
        COUNT_LABELS
            .iter()
            .zip(counts.values())
            .map(|(label, count)| format!("| {label} | {count} |")),
    );
    lines
}

/// The schedule's lines, and each disclosed entry's VID as text by leaf. What
/// the bundle does not hold is taken from the row at the entry's place: a
/// document's grade, and the VID of an entry whose record does not determine
/// it.
fn expected_schedule(
    stated: &[&str],
    facts: &RecordingFacts,
) -> Result<(Vec<String>, BTreeMap<u64, String>), String> {
    let mut lines: Vec<String> = SCHEDULE_HEAD.iter().map(ToString::to_string).collect();
    let mut names: BTreeMap<u64, String> = BTreeMap::new();
    let mut taken: BTreeSet<String> = BTreeSet::new();
    for entry in facts.disclosed() {
        let cells: Vec<&str> = stated
            .get(lines.len())
            .and_then(|row| row.strip_prefix("| ")?.strip_suffix(" |"))
            .map(|row| row.split(" | ").collect())
            .unwrap_or_default();
        let cell = |i: usize| cells.get(i).copied().unwrap_or_default();
        let name = match entry.entry_vid {
            Some(vid) => format!("{vid:032x}"),
            None => stated_vid(cell(1)).ok_or_else(|| {
                format!(
                    "section 3(A) has no row, or no readable entry VID, for the entry at leaf {}",
                    entry.leaf_index
                )
            })?,
        };
        if !taken.insert(name.clone()) {
            return Err(format!("section 3(A) names the entry {name} in two rows"));
        }
        lines.push(schedule_row(facts, entry, &name, cell(8)));
        names.insert(entry.leaf_index, name);
    }
    if names.is_empty() {
        lines.push(SCHEDULE_EMPTY.to_string());
    }
    Ok((lines, names))
}

fn stated_vid(cell: &str) -> Option<String> {
    let digits = cell.strip_prefix('`')?.strip_suffix('`')?;
    let vid = u128::from_str_radix(digits, 16).ok()?;
    (format!("{vid:032x}") == digits).then(|| digits.to_string())
}

fn schedule_row(
    facts: &RecordingFacts,
    entry: &EntryFactInput,
    name: &str,
    stated_documents: &str,
) -> String {
    let timing = facts.timing(entry);
    let bound = |tick: &ClockTickInput| format!("{} (seq {})", civil(tick.day()), tick.commit_seq);
    let clock = match (&timing.lower, &timing.upper) {
        (Some(lower), Some(upper)) => format!("{} .. {}", bound(lower), bound(upper)),
        (None, Some(upper)) => format!("<= {}", bound(upper)),
        (Some(lower), None) => format!(">= {}", bound(lower)),
        (None, None) => "no clock evidence".to_string(),
    };
    let grades: Vec<&str> = stated_documents
        .split("; ")
        .map(|document| {
            document
                .split_once(" (")
                .and_then(|(_, grade)| grade.strip_suffix(')'))
                .filter(|grade| GRADE_LABELS.contains(grade))
                .unwrap_or("a registered grade")
        })
        .collect();
    let documents = if entry.cited_document_oids.is_empty() {
        "*(none)*".to_string()
    } else {
        entry
            .cited_document_oids
            .iter()
            .enumerate()
            .map(|(i, document)| {
                format!(
                    "`{}` ({})",
                    hex(document),
                    grades.get(i).copied().unwrap_or("a registered grade")
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    format!(
        "| `{}` | `{name}` | {} | `{}` | {clock} | {} | `{:032x}` ({}) | `{}` | {documents} |",
        entry.leaf_index,
        effective_date(entry),
        entry.recorded_seq,
        timing
            .delay_days
            .map_or_else(|| "unknown".to_string(), |days| format!("{days}d")),
        entry.principal_vid,
        match facts.principal_kind(entry) {
            PrincipalKind::Person => "person",
            PrincipalKind::System => "system",
            PrincipalKind::Agent => "agent",
            PrincipalKind::Unknown => "unknown kind",
        },
        entry
            .session_vid
            .map_or_else(|| "none".to_string(), |session| format!("{session:032x}")),
    )
}

fn effective_date(entry: &EntryFactInput) -> String {
    entry
        .effective_day
        .map_or_else(|| "UNDATED".to_string(), civil)
}

fn custody_table(facts: &RecordingFacts) -> Vec<String> {
    let mut lines: Vec<String> = CUSTODY_HEAD.iter().map(ToString::to_string).collect();
    lines.extend(facts.custody_of_disclosed().into_iter().map(|event| {
        format!(
            "| `{:032x}` | `{}` | `{}` | {} ({}) |",
            event.event_vid,
            hex(&event.document_oid),
            event.commit_seq,
            event.kind,
            table_cell(&event.detail),
        )
    }));
    if lines.len() == CUSTODY_HEAD.len() {
        lines.push(CUSTODY_EMPTY.to_string());
    }
    lines
}

fn weakness_lines(facts: &RecordingFacts, names: &BTreeMap<u64, String>) -> Vec<String> {
    let mut lines = vec![WEAK_HEAD.to_string()];
    for entry in facts.disclosed() {
        let mut reasons: Vec<String> = Vec::new();
        if let Some(days) = facts.timing(entry).delay_days
            && days > DEFAULT_LATE_DELAY_DAYS
        {
            reasons.push(format!("recorded late ({days} days after effective date)"));
        }
        if facts.principal_kind(entry) == PrincipalKind::Agent {
            reasons.push("entered by an agent principal".to_string());
        }
        reasons.extend(
            entry
                .assertion_reasons
                .iter()
                .map(|code| format!("rests on a ManualAssertion (reason code {code})")),
        );
        if let Some(migration) = &entry.migration {
            let recorded = migration.claimed_recorded_at_ns.map_or_else(
                || {
                    "original recording time not supplied; claimed migration provenance only"
                        .to_string()
                },
                |ns| format!("original recording time {ns} ns is claimed only"),
            );
            reasons.push(format!(
                "migrated from `{}` ({recorded})",
                table_cell(&migration.source_system)
            ));
        }
        if reasons.is_empty() {
            continue;
        }
        lines.push(format!(
            "- Entry `{}` (effective {}, recorded seq `{}`): {}",
            names
                .get(&entry.leaf_index)
                .map_or("not in the schedule", String::as_str),
            effective_date(entry),
            entry.recorded_seq,
            reasons.join("; "),
        ));
    }
    if lines.len() == 1 {
        lines.push(WEAK_EMPTY.to_string());
    }
    lines
}

/// Text as a certification prints it inside a line.
fn table_cell(text: &str) -> String {
    text.replace('|', "/")
        .replace(['\n', '\r'], " ")
        .replace('<', "&lt;")
}

/// Whether the certification states exactly the lines the bundle gives.
fn same_lines(stated: &[&str], given: &[String]) -> Grade {
    for i in 0..stated.len().max(given.len()) {
        let why = match (stated.get(i), given.get(i)) {
            (Some(stated), Some(given)) if stated == given => continue,
            (Some(stated), Some(given)) => format!(
                "the certification states {}; the bundle gives {}",
                shown(stated),
                shown(given)
            ),
            (Some(stated), None) => format!(
                "the certification adds {}, which the bundle does not give",
                shown(stated)
            ),
            (None, Some(given)) => {
                format!("the certification leaves out {}", shown(given))
            }
            (None, None) => continue,
        };
        return Grade::Fail(why);
    }
    Grade::Pass
}

/// A line quoted in a reason, cut where it stops being readable.
fn shown(line: &str) -> String {
    const LONGEST: usize = 400;
    match line.char_indices().nth(LONGEST) {
        Some((end, _)) => format!("{:?}…", &line[..end]),
        None => format!("{line:?}"),
    }
}

/// Leaf indices as text, the first twenty of them.
fn leaves(leaves: &[u64]) -> String {
    const LISTED: usize = 20;
    let more = leaves.len().saturating_sub(LISTED);
    let listed: Vec<String> = leaves.iter().take(LISTED).map(u64::to_string).collect();
    if more > 0 {
        format!("leaves {} and {more} more", listed.join(", "))
    } else {
        format!("leaves {}", listed.join(", "))
    }
}

/// Acceptance test for `fa-r8zg.46`:
/// `fa-verify` independently recomputes FRE 902(11) counts from authenticated
/// records and rejects ANY altered count in the Markdown template, binary
/// counts blob, or digest — including an adversary who re-hashes the forged
/// template — naming the exact differing field.
#[cfg(test)]
#[test]
fn altered_902_11_counts_are_rejected() {
    fn render_template(counts: &Fre90211Counts, digest_hex: &str) -> String {
        format!(
            "# Business-Records Certification Template (FRE 902(11) / Rule 803(6))\n\
             \n\
             ## 1. Matter and Production Identification\n\
             - **FRE 902(11) Counts Digest (`fa:fre-902-11-counts:v1`):** `{digest_hex}`\n\
             \n\
             ## 2. Recorded Fact Counts (Recomputable Offline)\n\
             | Metric | Count |\n\
             | :--- | ---: |\n\
             | Total in-scope entries | {} |\n\
             | Disclosed entries | {} |\n\
             | Privileged entries withheld | {} |\n\
             | Recorded before effective date | {} |\n\
             | Recorded within 1 day of effective date | {} |\n\
             | Recorded 2–7 days after effective date | {} |\n\
             | Recorded 8–30 days after effective date | {} |\n\
             | Recorded more than 30 days after effective date | {} |\n\
             | No clock evidence (delay unknown) | {} |\n\
             | Principal kind: person | {} |\n\
             | Principal kind: system | {} |\n\
             | Principal kind: agent | {} |\n\
             | Principal kind: unknown kind | {} |\n\
             | Weak items: late recording (>30 days) | {} |\n\
             | Weak items: agent-made | {} |\n\
             | Weak items: manual assertion | {} |\n\
             | Weak items: migrated (original recording time claimed only) | {} |\n\
             | Custody events of cited documents | {} |\n",
            counts.total_entries,
            counts.disclosed_entries,
            counts.privileged_withheld_entries,
            counts.delay_before_effective_date,
            counts.delay_within_1_day,
            counts.delay_2_to_7_days,
            counts.delay_8_to_30_days,
            counts.delay_over_30_days,
            counts.no_clock_evidence,
            counts.principal_person,
            counts.principal_system,
            counts.principal_agent,
            counts.principal_unknown_kind,
            counts.weak_late_entries,
            counts.weak_agent_made_entries,
            counts.weak_manual_assertion_entries,
            counts.weak_migrated_entries,
            counts.custody_receipt_count,
        )
    }

    // An independent authenticated corpus covering every bucket.
    let facts = corpus();
    let expected = recompute_fre_902_11_counts(&facts);
    assert_eq!(expected.total_entries, 4);
    assert_eq!(expected.disclosed_entries, 3);
    assert_eq!(expected.privileged_withheld_entries, 1);
    assert_eq!(expected.delay_within_1_day, 1);
    assert_eq!(expected.delay_over_30_days, 1);
    assert_eq!(expected.no_clock_evidence, 1);
    assert_eq!(expected.principal_person, 1);
    assert_eq!(expected.principal_agent, 1);
    assert_eq!(expected.principal_unknown_kind, 1);
    assert_eq!(expected.weak_late_entries, 1);
    assert_eq!(expected.weak_agent_made_entries, 1);
    assert_eq!(expected.weak_manual_assertion_entries, 1);
    assert_eq!(expected.weak_migrated_entries, 1);
    assert_eq!(expected.custody_receipt_count, 1);

    let bin = expected.canonical_bytes();
    let digest_hex = hex(&expected.digest());
    let honest_md = render_template(&expected, &digest_hex);

    // 1. Positive control: honest template + canonical binary counts verify cleanly.
    let verified = verify_fre_902_11_template(&honest_md, Some(&bin), &expected)
        .expect("honest FRE 902(11) template verifies");
    assert_eq!(verified.counts, expected);
    assert_eq!(verified.counts_digest, expected.digest());

    // 2. Planted negative A: editing one row in the Markdown table without
    //    re-hashing fails with CountsDigestMismatch.
    let edited_md = honest_md.replace(
        "| Weak items: late recording (>30 days) | 1 |",
        "| Weak items: late recording (>30 days) | 0 |",
    );
    assert!(matches!(
        verify_fre_902_11_template(&edited_md, Some(&bin), &expected),
        Err(Fre90211Error::CountsDigestMismatch { .. })
    ));

    // 3. Planted negative B: an adversary alters a count AND re-hashes the
    //    forged table + binary counts so the internal digest matches; offline
    //    verification against recomputed bundle counts MUST still reject it by field name!
    let mut forged = expected;
    forged.delay_over_30_days = 0;
    forged.weak_late_entries = 0;
    forged.delay_within_1_day = 2;
    let forged_bin = forged.canonical_bytes();
    let forged_md = render_template(&forged, &hex(&forged.digest()));
    let err = verify_fre_902_11_template(&forged_md, Some(&forged_bin), &expected)
        .expect_err("re-hashed forged counts must be rejected against recomputed counts");
    match err {
        Fre90211Error::RecomputedCountsMismatch(diffs) => {
            assert!(
                diffs.iter().any(|d| d.contains("weak_late_entries")),
                "expected weak_late_entries in {diffs:?}"
            );
            assert!(
                diffs.iter().any(|d| d.contains("delay_over_30_days")),
                "expected delay_over_30_days in {diffs:?}"
            );
        }
        other => panic!("expected RecomputedCountsMismatch, got {other:?}"),
    }

    // 4. Planted negative C: every single one of the 18 count fields, when
    //    altered (even with a freshly forged digest), is rejected by name!
    type CountMutation = (&'static str, fn(&mut Fre90211Counts));
    let mutations: [CountMutation; 18] = [
        ("total_entries", |c| c.total_entries += 1),
        ("disclosed_entries", |c| c.disclosed_entries += 1),
        ("privileged_withheld_entries", |c| {
            c.privileged_withheld_entries += 1
        }),
        ("delay_before_effective_date", |c| {
            c.delay_before_effective_date += 1
        }),
        ("delay_within_1_day", |c| c.delay_within_1_day += 1),
        ("delay_2_to_7_days", |c| c.delay_2_to_7_days += 1),
        ("delay_8_to_30_days", |c| c.delay_8_to_30_days += 1),
        ("delay_over_30_days", |c| c.delay_over_30_days += 1),
        ("no_clock_evidence", |c| c.no_clock_evidence += 1),
        ("principal_person", |c| c.principal_person += 1),
        ("principal_system", |c| c.principal_system += 1),
        ("principal_agent", |c| c.principal_agent += 1),
        ("principal_unknown_kind", |c| c.principal_unknown_kind += 1),
        ("weak_late_entries", |c| c.weak_late_entries += 1),
        ("weak_agent_made_entries", |c| {
            c.weak_agent_made_entries += 1
        }),
        ("weak_manual_assertion_entries", |c| {
            c.weak_manual_assertion_entries += 1
        }),
        ("weak_migrated_entries", |c| c.weak_migrated_entries += 1),
        ("custody_receipt_count", |c| c.custody_receipt_count += 1),
    ];
    for (field, mutate) in mutations {
        let mut altered = expected;
        mutate(&mut altered);
        let altered_bin = altered.canonical_bytes();
        let altered_md = render_template(&altered, &hex(&altered.digest()));
        let res = verify_fre_902_11_template(&altered_md, Some(&altered_bin), &expected);
        assert!(
            res.is_err(),
            "mutating `{field}` must be rejected offline, got Ok"
        );
    }

    // 5. Planted negative D: corrupted binary counts magic or truncated payload fails decode.
    let mut bad_magic = bin.clone();
    bad_magic[6] ^= 0xff;
    assert!(matches!(
        verify_fre_902_11_template(&honest_md, Some(&bad_magic), &expected),
        Err(Fre90211Error::Decode(_))
    ));
    let truncated = &bin[..bin.len() - 4];
    assert!(matches!(
        verify_fre_902_11_template(&honest_md, Some(truncated), &expected),
        Err(Fre90211Error::Decode(_))
    ));

    // 6. Planted negative E (review #55643 item 7): an entry recorded 364 days BEFORE its
    //    effective date counts in `delay_before_effective_date`, NEVER `delay_within_1_day`!
    let early = RecordingFacts {
        entries: vec![EntryFactInput {
            effective_day: Some(20_864), // 364 days AFTER tick day 20_500
            cited_document_oids: Vec::new(),
            ..facts.entries[0].clone()
        }],
        custody_events: Vec::new(),
        ..facts.clone()
    };
    let early_counts = recompute_fre_902_11_counts(&early);
    assert_eq!(early_counts.delay_before_effective_date, 1);
    assert_eq!(early_counts.delay_within_1_day, 0);
    early_counts
        .check_internal_invariants()
        .expect("early count satisfies internal invariants");

    // 7. Planted negative F (review #55643 item 7): duplicate table row label is refused!
    let dup_md = format!("{honest_md}| Disclosed entries | 99 |\n");
    assert!(matches!(
        parse_fre_902_11_template(&dup_md),
        Err(Fre90211Error::TemplateFormat(msg)) if msg.contains("duplicate")
    ));
}

/// An independent corpus covering every bucket:
/// - 1 timely person entry (delay 0 days) with 1 custody receipt
/// - 1 late agent entry (delay 45 days) with a manual assertion
/// - 1 migrated entry by an unregistered principal with no clock bound
/// - 1 entry that cites a withheld document
#[cfg(test)]
fn corpus() -> RecordingFacts {
    let (doc_a, doc_b) = ([0xAA; 32], [0xBB; 32]);
    let entry = EntryFactInput {
        leaf_index: 5,
        entry_vid: Some(1),
        recorded_seq: 10,
        effective_day: Some(20_500),
        principal_vid: 101,
        session_vid: None,
        assertion_reasons: Vec::new(),
        migration: None,
        cited_document_oids: vec![doc_a],
    };
    let tick = |leaf_index, commit_seq, day: u64| ClockTickInput {
        leaf_index,
        commit_seq,
        observed_utc_ns: day * NANOS_PER_DAY + 3_600_000_000_000,
    };
    RecordingFacts {
        entries: vec![
            entry.clone(),
            EntryFactInput {
                leaf_index: 9,
                entry_vid: Some(2),
                recorded_seq: 20,
                principal_vid: 102,
                session_vid: Some(77),
                assertion_reasons: vec![3],
                cited_document_oids: Vec::new(),
                ..entry.clone()
            },
            EntryFactInput {
                leaf_index: 14,
                // Its record does not determine its identity.
                entry_vid: None,
                recorded_seq: 30,
                effective_day: Some(20_540),
                principal_vid: 999, // unregistered -> Unknown
                migration: Some(MigrationInput {
                    source_system: "Quick|Books\n<old".to_string(),
                    claimed_recorded_at_ns: None,
                }),
                cited_document_oids: Vec::new(),
                ..entry.clone()
            },
            EntryFactInput {
                leaf_index: 16,
                entry_vid: Some(4),
                recorded_seq: 35,
                effective_day: Some(20_540),
                cited_document_oids: vec![doc_b],
                ..entry
            },
        ],
        clock_ticks: vec![tick(6, 11, 20_500), tick(10, 21, 20_545)],
        principal_kinds: BTreeMap::from([
            (101, PrincipalKind::Person),
            (102, PrincipalKind::Agent),
        ]),
        custody_events: vec![CustodyEventInput {
            leaf_index: 3,
            event_vid: 700,
            document_oid: doc_a,
            commit_seq: 4,
            kind: "ImportReceipt",
            detail: format!("uploaded by {:032x}, received by {:032x}", 101, 101),
        }],
        withheld_documents: BTreeSet::from([doc_b]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{BundleScope, Completeness};

    const DIGEST: [u8; 32] = [0x11; 32];

    fn manifest() -> Manifest {
        Manifest {
            book_id: [0x22; 16],
            branch_id: [0; 16],
            through_seq: 40,
            leaf_count: 20,
            checkpoint_oid: [0x33; 32],
            scope: BundleScope::Prefix,
            completeness: Completeness::SeqRangeComplete { from: 0, to: 20 },
        }
    }

    /// The certification of [`corpus`], written out by hand from the
    /// producer's published form rather than through this module's renderer.
    fn certification() -> String {
        let counts_digest = hex(&recompute_fre_902_11_counts(&corpus()).digest());
        let (doc_a, doc_b) = ("aa".repeat(32), "bb".repeat(32));
        let (book, branch) = ("22".repeat(16), "00".repeat(16));
        let (checkpoint, bundle) = ("33".repeat(32), "11".repeat(32));
        format!(
            "# Business-Records Certification Template (FRE 902(11) / Rule 803(6))\n\
             \n\
             ## 1. Matter and Production Identification\n\
             - **Matter ID:** `M-1`\n\
             - **Book ID:** `{book}`\n\
             - **Branch ID:** `{branch}`\n\
             - **Journal Prefix Through Sequence:** `40`\n\
             - **Transparency Checkpoint OID:** `{checkpoint}`\n\
             - **Evidence Bundle Digest (`fa:bundle:v1`):** `{bundle}`\n\
             - **FRE 902(11) Counts Digest (`fa:fre-902-11-counts:v1`):** `{counts_digest}`\n\
             \n\
             How to recompute the facts below.\n\
             \n\
             ## 2. Recorded Fact Counts (Recomputable Offline)\n\
             | Metric | Count |\n\
             | :--- | ---: |\n\
             | Total in-scope entries | 4 |\n\
             | Disclosed entries | 3 |\n\
             | Privileged entries withheld | 1 |\n\
             | Recorded before effective date | 0 |\n\
             | Recorded within 1 day of effective date | 1 |\n\
             | Recorded 2–7 days after effective date | 0 |\n\
             | Recorded 8–30 days after effective date | 0 |\n\
             | Recorded more than 30 days after effective date | 1 |\n\
             | No clock evidence (delay unknown) | 1 |\n\
             | Principal kind: person | 1 |\n\
             | Principal kind: system | 0 |\n\
             | Principal kind: agent | 1 |\n\
             | Principal kind: unknown kind | 1 |\n\
             | Weak items: late recording (>30 days) | 1 |\n\
             | Weak items: agent-made | 1 |\n\
             | Weak items: manual assertion | 1 |\n\
             | Weak items: migrated (original recording time claimed only) | 1 |\n\
             | Custody events of cited documents | 1 |\n\
             \n\
             ## 3. Journaled Facts Supporting Rule 803(6)\n\
             ### 3(A). Per-Entry Recording, Clock Bounds, Principal, Session, and Information Sources\n\
             | Leaf | Entry VID | Effective Date | Recorded Seq | Bounding Clock Evidence | Delay | Principal (Kind) | Session | Source Documents & Grades |\n\
             | ---: | :--- | :--- | ---: | :--- | ---: | :--- | :--- | :--- |\n\
             | `5` | `00000000000000000000000000000001` | 2026-02-16 | `10` | <= 2026-02-16 (seq 11) | 0d | `00000000000000000000000000000065` (person) | `none` | `{doc_a}` (HumanUpload) |\n\
             | `9` | `00000000000000000000000000000002` | 2026-02-16 | `20` | 2026-02-16 (seq 11) .. 2026-04-02 (seq 21) | 45d | `00000000000000000000000000000066` (agent) | `0000000000000000000000000000004d` | *(none)* |\n\
             | `14` | `00000000000000000000000000000003` | 2026-03-28 | `30` | >= 2026-04-02 (seq 21) | unknown | `000000000000000000000000000003e7` (unknown kind) | `none` | *(none)* |\n\
             \n\
             > **Privileged Records Withheld:** `1` entries cite a document withheld in full and are left out of the schedule above. The Privilege Log lists each such document: `{doc_b}`.\n\
             \n\
             ### 3(B). Custody Events\n\
             | Event VID | Document OID | Commit Seq | Event |\n\
             | :--- | :--- | ---: | :--- |\n\
             | `000000000000000000000000000002bc` | `{doc_a}` | `4` | ImportReceipt (uploaded by 00000000000000000000000000000065, received by 00000000000000000000000000000065) |\n\
             \n\
             ## 4. Weaknesses Requiring Custodian and Counsel Review Before Signing\n\
             - Entry `00000000000000000000000000000002` (effective 2026-02-16, recorded seq `20`): recorded late (45 days after effective date); entered by an agent principal; rests on a ManualAssertion (reason code 3)\n\
             - Entry `00000000000000000000000000000003` (effective 2026-03-28, recorded seq `30`): migrated from `Quick/Books &lt;old` (original recording time not supplied; claimed migration provenance only)\n\
             \n\
             ## 5. Custodian Certification Statements (UNSIGNED — To Be Completed by a Named Person)\n\
             I, `[NAME AND TITLE OF RECORDS CUSTODIAN]`, state the following.\n"
        )
    }

    fn judge(text: &str, facts: &RecordingFacts) -> Vec<BundleCheck> {
        verify_fre_902_11_certification(text, &manifest(), &DIGEST, facts)
    }

    /// The names of the checks that failed, and of those that did not run.
    fn failed(checks: &[BundleCheck]) -> (Vec<&'static str>, Vec<&'static str>) {
        let named = |wanted: fn(&Grade) -> bool| {
            checks
                .iter()
                .filter(|c| wanted(&c.grade))
                .map(|c| c.check)
                .collect()
        };
        (
            named(|g| matches!(g, Grade::Fail(_))),
            named(|g| matches!(g, Grade::Unrun(_))),
        )
    }

    /// `text` with its one `from` replaced.
    fn altered(text: &str, from: &str, to: &str) -> String {
        assert_eq!(text.matches(from).count(), 1, "`{from}` is not unique");
        text.replace(from, to)
    }

    #[test]
    fn a_certification_that_states_the_bundles_own_facts_passes_every_check() {
        let checks = judge(&certification(), &corpus());
        assert_eq!(
            checks.iter().map(|c| c.check).collect::<Vec<_>>(),
            [
                "certification_identity",
                "certification_withheld",
                "certification_counts",
                "certification_schedule",
                "certification_custody",
                "certification_weaknesses",
            ]
        );
        for c in &checks {
            assert_eq!(c.grade, Grade::Pass, "{}: {}", c.check, c.subject);
            assert_eq!(c.scope, "fre_902_11");
        }
        // What the bundle cannot settle is said, not implied.
        assert!(checks[0].subject.contains("are not judged"), "{checks:?}");
        assert!(checks[1].subject.contains("(leaves 16)"), "{checks:?}");
        assert!(checks[1].subject.contains("is not judged"), "{checks:?}");
        assert!(checks[3].subject.contains("grades are as stated"));
        assert!(checks[3].subject.contains("(leaves 14)"), "{checks:?}");
    }

    #[test]
    fn each_altered_fact_fails_the_check_that_covers_it() {
        let facts = corpus();
        let honest = certification();
        let doc_a = "aa".repeat(32);
        let doc_b = "bb".repeat(32);
        let withheld = honest
            .lines()
            .find(|line| line.starts_with(WITHHELD_NOTE))
            .unwrap()
            .to_string()
            + "\n";
        let row_2 = honest
            .lines()
            .find(|line| line.starts_with("| `9` |"))
            .unwrap()
            .to_string()
            + "\n";
        let weak_3 = honest
            .lines()
            .find(|line| line.starts_with("- Entry `") && line.contains("migrated"))
            .unwrap()
            .to_string()
            + "\n";
        let cases: Vec<(&str, String, &str)> = vec![
            (
                "certification_identity",
                "Through Sequence:** `40`".into(),
                "Through Sequence:** `41`",
            ),
            (
                "certification_identity",
                format!("(`fa:bundle:v1`):** `{}`", "11".repeat(32)),
                "(`fa:bundle:v1`):** `12`",
            ),
            (
                "certification_identity",
                "- **Matter ID:** `M-1`\n".into(),
                "- **Matter ID:** `M-1`\n- **Book ID:** `other`\n",
            ),
            // The bundle says which documents are withheld. A page cannot
            // name another one, name fewer, or keep quiet about it.
            (
                "certification_withheld",
                format!("each such document: `{doc_b}`"),
                "each such document: `cc`",
            ),
            (
                "certification_withheld",
                "`1` entries cite".into(),
                "`0` entries cite",
            ),
            ("certification_withheld", withheld, ""),
            // Section 2 holds the counts and nothing beside them.
            (
                "certification_counts",
                "(Recomputable Offline)\n".into(),
                "(Recomputable Offline)\nThe late entry below is a mistake of the program.\n",
            ),
            (
                "certification_counts",
                "| Disclosed entries | 3 |\n".into(),
                "| Disclosed entries | 3 |\n| Disclosed entries | three |\n",
            ),
            (
                "certification_counts",
                "| Weak items: agent-made | 1 |".into(),
                "| Weak items: agent-made | 0 |",
            ),
            ("certification_schedule", "| 45d |".into(), "| 5d |"),
            ("certification_schedule", "(agent)".into(), "(person)"),
            (
                "certification_schedule",
                "<= 2026-02-16 (seq 11)".into(),
                "<= 2026-02-17 (seq 11)",
            ),
            (
                "certification_schedule",
                "`0000000000000000000000000000004d`".into(),
                "`none`",
            ),
            (
                "certification_schedule",
                format!("`{doc_a}` (HumanUpload)"),
                "*(none)*",
            ),
            (
                "certification_schedule",
                "(HumanUpload)".into(),
                "(Notarized)",
            ),
            ("certification_schedule", row_2, ""),
            (
                "certification_custody",
                "received by 00000000000000000000000000000065".into(),
                "received by 00000000000000000000000000000066",
            ),
            (
                "certification_weaknesses",
                "; entered by an agent principal".into(),
                "",
            ),
            (
                "certification_weaknesses",
                "(reason code 3)".into(),
                "(reason code 4)",
            ),
            ("certification_weaknesses", weak_3, ""),
            (
                "certification_weaknesses",
                "## 5.".into(),
                "- Entry `0` is sound.\n## 5.",
            ),
        ];
        for (covering, from, to) in cases {
            let (failures, unrun) = failed(&judge(&altered(&honest, &from, to), &facts));
            assert_eq!(failures, [covering], "`{from}` -> `{to}`");
            // Section 4 names entries by the schedule, so it waits for it.
            let waiting: &[&str] = if covering == "certification_schedule" {
                &["certification_weaknesses"]
            } else {
                &[]
            };
            assert_eq!(unrun, waiting, "`{from}` -> `{to}`");
        }
    }

    #[test]
    fn a_certification_whose_sections_cannot_be_read_fails_and_leaves_no_check_silent() {
        let facts = corpus();
        let honest = certification();
        for (from, to, why) in [
            ("## 4. Weak", "## 4a. Weak", "has no section `## 4.`"),
            (
                "## 5. Custodian",
                "## 4. More\n## 5. Custodian",
                "more than once",
            ),
            ("### 3(B). Cust", "### 3(C). Cust", "`### 3(B).`"),
            // A second section 4 a reader sees and the comparison would not.
            (
                "state the following.\n",
                "state the following.\n  ## 4. None\n",
                "more than once",
            ),
            (
                "state the following.\n",
                "state the following.\n##  4. None\n",
                "more than once",
            ),
            (
                "state the following.\n",
                "state the following.\n#\t4. None\n",
                "more than once",
            ),
            // Text before or after the facts that keeps a reader from them.
            ("`M-1`\n", "`M-1`\n<!--\n", "an angle bracket"),
            ("`M-1`\n", "`M-1`\n```\n", "a code block"),
            (
                "state the following.\n",
                "state the following. <style>table { display: none }</style>\n",
                "an angle bracket",
            ),
            // Several lines to a reader, and one to a check that splits at
            // line feeds alone.
            (
                "`M-1`\n",
                "`M-1`\rNote.\r\r## 2. Counts\r\r~~~\n",
                "a bare carriage return",
            ),
        ] {
            let checks = judge(&altered(&honest, from, to), &facts);
            let (failures, unrun) = failed(&checks);
            assert_eq!(failures, ["certification_schedule"], "{from}");
            assert_eq!(unrun.len(), 4, "{from}");
            let Grade::Fail(reason) = &checks[1].grade else {
                panic!("{checks:?}");
            };
            assert!(reason.contains(why), "{reason}");
        }
    }

    /// A producer who hides a weak entry by calling its document privileged on
    /// the page alone contradicts the bundle it signed.
    #[test]
    fn a_page_cannot_withhold_an_entry_the_bundle_does_not() {
        let mut facts = corpus();
        facts.withheld_documents.clear();
        let checks = judge(&certification(), &facts);
        assert_eq!(
            failed(&checks).0,
            [
                "certification_withheld",
                "certification_counts",
                "certification_schedule"
            ]
        );
        assert!(checks[1].subject.contains("names no document as withheld"));
    }

    #[test]
    fn an_entry_identity_only_the_certification_states_is_held_to_one_row_and_one_name() {
        let facts = corpus();
        let honest = certification();
        let (three, seven) = ("0".repeat(31) + "3", "0".repeat(31) + "7");
        // The record does not determine it, so another name passes when both
        // sections use it, and the subject says so.
        let checks = judge(&honest.replace(&three, &seven), &facts);
        assert!(checks.iter().all(|c| c.grade == Grade::Pass), "{checks:?}");
        // Used in the schedule alone, it no longer matches section 4.
        let schedule_only = altered(
            &honest,
            &format!("| `14` | `{three}`"),
            &format!("| `14` | `{seven}`"),
        );
        assert_eq!(
            failed(&judge(&schedule_only, &facts)).0,
            ["certification_weaknesses"]
        );
        // It cannot be another row's entry.
        let twice = altered(
            &honest,
            &format!("| `14` | `{three}`"),
            &format!("| `14` | `{}2`", "0".repeat(31)),
        );
        assert_eq!(failed(&judge(&twice, &facts)).0, ["certification_schedule"]);
    }

    #[test]
    fn a_late_entry_is_certain_from_an_earlier_clock_record_and_a_timely_one_is_not() {
        let facts = corpus();
        let mut entry = facts.entries[2].clone();
        // Only an earlier record bounds it: day 20,545.
        for (effective, delay) in [(20_515, None), (20_514, Some(31)), (20_545, None)] {
            entry.effective_day = Some(effective);
            assert_eq!(facts.timing(&entry).delay_days, delay, "{effective}");
        }
        entry.effective_day = None;
        assert_eq!(facts.timing(&entry).delay_days, None);
        // Clock records that run backwards bound nothing.
        let mut backwards = facts.clone();
        backwards.clock_ticks[1].observed_utc_ns = 20_499 * NANOS_PER_DAY;
        assert_eq!(backwards.timing(&facts.entries[1]).delay_days, None);
    }
}
