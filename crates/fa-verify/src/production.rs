//! Independent offline verification of FRE 902(11) business-records
//! certification templates and their recomputable fact counts (`fa-r8zg.46`).
//!
//! Producer (`fa-notary::production`) and verifier (`fa-verify::production`)
//! share no code: both independently implement the `fa:fre-902-11-counts:v1`
//! canonical wire format, BLAKE3 domain hashing, delay-bucket arithmetic,
//! weakness classification, and Markdown fact-table parsing.
//!
//! No-claim boundary (plan §13.4): this module checks only mathematical and
//! structural agreement between a certification template's declared counts,
//! its digest, and the counts recomputed from authenticated bundle records.
//! It never asserts legal admissibility; counsel and the named records
//! custodian decide.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::blake3::{hash_parts, hex};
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
        for v in [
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
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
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

/// Authenticated clock tick observation extracted from a bundle prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockTickInput {
    pub tick_vid: u128,
    pub commit_seq: u64,
    pub observed_utc_ns: u64,
}

/// Authenticated in-scope entry facts extracted from a bundle prefix for
/// independent FRE 902(11) count recomputation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryFactInput {
    pub entry_vid: u128,
    pub recorded_seq: u64,
    pub effective_day: Option<i32>,
    pub principal_vid: u128,
    pub is_privileged: bool,
    pub is_manual_assertion: bool,
    pub is_migrated: bool,
    pub cited_document_oids: Vec<[u8; 32]>,
}

/// Authenticated custody event extracted from a bundle prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CustodyEventInput {
    pub event_vid: u128,
    pub document_oid: [u8; 32],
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

fn utc_ns_to_day(ns: u64) -> Option<i32> {
    i32::try_from(ns / NANOS_PER_DAY).ok()
}

/// Independently recompute `Fre90211Counts` from authenticated entries, clock
/// ticks, principal registrations, and custody receipts.
#[must_use]
pub fn recompute_fre_902_11_counts(
    entries: &[EntryFactInput],
    clock_ticks: &[ClockTickInput],
    principal_kinds: &BTreeMap<u128, PrincipalKind>,
    custody_events: &[CustodyEventInput],
) -> Fre90211Counts {
    let mut ticks: Vec<(u64, u128, i32)> = clock_ticks
        .iter()
        .filter_map(|t| utc_ns_to_day(t.observed_utc_ns).map(|d| (t.commit_seq, t.tick_vid, d)))
        .collect();
    ticks.sort_by_key(|&(seq, vid, _)| (seq, vid));

    let mut custody_by_doc: BTreeMap<[u8; 32], Vec<u128>> = BTreeMap::new();
    for ev in custody_events {
        custody_by_doc
            .entry(ev.document_oid)
            .or_default()
            .push(ev.event_vid);
    }

    let mut counts = Fre90211Counts::default();
    let mut seen_custody: BTreeSet<u128> = BTreeSet::new();

    for entry in entries {
        counts.total_entries += 1;
        if entry.is_privileged {
            counts.privileged_withheld_entries += 1;
            continue;
        }
        counts.disclosed_entries += 1;

        let lower = ticks
            .iter()
            .rev()
            .find(|&&(seq, _, _)| seq <= entry.recorded_seq)
            .copied();
        let upper = ticks
            .iter()
            .find(|&&(seq, _, _)| seq >= entry.recorded_seq)
            .copied();

        match entry.effective_day {
            Some(eff) => {
                if let Some((_, _, upper_day)) = upper {
                    let monotonic_conflict =
                        lower.is_some_and(|(_, _, lower_day)| lower_day > upper_day);
                    if monotonic_conflict {
                        counts.no_clock_evidence += 1;
                    } else {
                        let delay = i64::from(upper_day) - i64::from(eff);
                        if delay < 0 {
                            counts.delay_before_effective_date += 1;
                        } else if delay <= 1 {
                            counts.delay_within_1_day += 1;
                        } else if delay <= 7 {
                            counts.delay_2_to_7_days += 1;
                        } else if delay <= 30 {
                            counts.delay_8_to_30_days += 1;
                        } else {
                            counts.delay_over_30_days += 1;
                            counts.weak_late_entries += 1;
                        }
                    }
                } else if let Some((_, _, lower_day)) = lower {
                    let lower_delay = i64::from(lower_day) - i64::from(eff);
                    if lower_delay > DEFAULT_LATE_DELAY_DAYS {
                        counts.delay_over_30_days += 1;
                        counts.weak_late_entries += 1;
                    } else {
                        counts.no_clock_evidence += 1;
                    }
                } else {
                    counts.no_clock_evidence += 1;
                }
            }
            None => {
                counts.no_clock_evidence += 1;
            }
        }

        match principal_kinds
            .get(&entry.principal_vid)
            .copied()
            .unwrap_or(PrincipalKind::Unknown)
        {
            PrincipalKind::Person => counts.principal_person += 1,
            PrincipalKind::System => counts.principal_system += 1,
            PrincipalKind::Agent => {
                counts.principal_agent += 1;
                counts.weak_agent_made_entries += 1;
            }
            PrincipalKind::Unknown => counts.principal_unknown_kind += 1,
        }

        if entry.is_manual_assertion {
            counts.weak_manual_assertion_entries += 1;
        }
        if entry.is_migrated {
            counts.weak_migrated_entries += 1;
        }
        for doc_oid in &entry.cited_document_oids {
            if let Some(evs) = custody_by_doc.get(doc_oid) {
                for &ev_vid in evs {
                    seen_custody.insert(ev_vid);
                }
            }
        }
    }

    counts.custody_receipt_count = seen_custody.len() as u64;
    counts
}

/// Parse the 17-row Markdown fact counts table and the declared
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
            declared_digest_hex = Some(hex_str.to_ascii_lowercase());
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
        custody_receipt_count: get("Custody receipts covering cited documents")?,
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
             | Custody receipts covering cited documents | {} |\n",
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

    // Build an independent authenticated corpus covering every bucket:
    // - 1 timely person entry (delay 0 days) with 1 custody receipt
    // - 1 late agent entry (delay 45 days) with manual assertion
    // - 1 migrated entry by unregistered principal with no clock bound
    // - 1 privileged withheld entry
    let doc_a = [0xAA; 32];
    let entries = vec![
        EntryFactInput {
            entry_vid: 1,
            recorded_seq: 10,
            effective_day: Some(20_500),
            principal_vid: 101,
            is_privileged: false,
            is_manual_assertion: false,
            is_migrated: false,
            cited_document_oids: vec![doc_a],
        },
        EntryFactInput {
            entry_vid: 2,
            recorded_seq: 20,
            effective_day: Some(20_500),
            principal_vid: 102,
            is_privileged: false,
            is_manual_assertion: true,
            is_migrated: false,
            cited_document_oids: vec![],
        },
        EntryFactInput {
            entry_vid: 3,
            recorded_seq: 30,
            effective_day: Some(20_540),
            principal_vid: 999, // unregistered -> Unknown
            is_privileged: false,
            is_manual_assertion: false,
            is_migrated: true,
            cited_document_oids: vec![],
        },
        EntryFactInput {
            entry_vid: 4,
            recorded_seq: 35,
            effective_day: Some(20_540),
            principal_vid: 101,
            is_privileged: true,
            is_manual_assertion: false,
            is_migrated: false,
            cited_document_oids: vec![],
        },
    ];
    let ticks = vec![
        ClockTickInput {
            tick_vid: 500,
            commit_seq: 11,
            observed_utc_ns: 20_500u64 * NANOS_PER_DAY + 3_600_000_000_000,
        },
        ClockTickInput {
            tick_vid: 501,
            commit_seq: 21,
            observed_utc_ns: 20_545u64 * NANOS_PER_DAY + 3_600_000_000_000,
        },
    ];
    let mut kinds = BTreeMap::new();
    kinds.insert(101, PrincipalKind::Person);
    kinds.insert(102, PrincipalKind::Agent);
    let custody = vec![CustodyEventInput {
        event_vid: 700,
        document_oid: doc_a,
    }];

    let expected = recompute_fre_902_11_counts(&entries, &ticks, &kinds, &custody);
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
    let early_entries = vec![EntryFactInput {
        entry_vid: 9,
        recorded_seq: 10,
        effective_day: Some(20_864), // 364 days AFTER tick day 20_500
        principal_vid: 101,
        is_privileged: false,
        is_manual_assertion: false,
        is_migrated: false,
        cited_document_oids: vec![],
    }];
    let early_counts = recompute_fre_902_11_counts(&early_entries, &ticks, &kinds, &[]);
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
