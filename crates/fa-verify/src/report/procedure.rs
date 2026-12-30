//! Independent replay of JET, duplicate, number, graph, tracing and Benford procedures.
//!
//! The complete journal prefix supplies the population; native read witnesses
//! and the producer's findings supply no arithmetic or period metadata. These
//! profiles accept `jet.round_amounts` and `jet.period_end_timing` v1 without an
//! effective-date cutoff, and v2 with an optional inclusive cutoff. Same-day
//! duplicates v1 uses the all-date population and no parameters. Different-date
//! duplicates v1 pairs each posting with its nearest later unrelated occurrence
//! within the inclusive `window_days` parameter. Benford digit profiles v2 select
//! one currency, side and optional account type from the all-date population,
//! with exact fixed-point statistics. Round-amount density v1 compares each
//! account's nonzero legs with the book's rate using exact integer thresholds.
//! Weekend v1 uses the literal document date when present and the effective
//! date otherwise, including dates outside a declared fiscal calendar.
//! Suspense aging v3 reconstructs unsettled items at an optional effective
//! cutoff and uses the account roles declared at the recorded frontier.
//! Capitalization v2 screens live fixed-asset debits against expense and
//! accrued-expense credits using the same historical chart and role controls.
//! Inventory aging v3 uses authenticated inventory roles and credit relief
//! within the selected effective window. Balance-sheet solvency v3 preserves
//! signed contra-account balances and applies a declared haircut per native
//! unit, or independently replays documented valuation schedules with explicit
//! dates, supersession and entity scope. Instrument subjects bind to their
//! journaled REA declaration, carrying account and registered native unit.
//! Cash-flow solvency v6 and v7 independently select the as-of screen or the
//! complete live inline maturity schedule. V7 binds the same-day ordering
//! parameter. Both versions preserve entity/unit
//! partitions, installment settlement relief and recorded evidence intake;
//! document contents, external terms truth and legal sufficiency are unjudged.
//! Post-closing v1
//! reconstructs the first journaled close of each period and compares it with
//! each live posting's recording sequence. Unusual-accounts v2 independently
//! counts undirected debit/credit pairs once per live entry against the
//! authenticated chart, including split and reciprocal legs.
//! Preparer rarity and manual-versus-rule v1 count live entry/account incidence
//! from authenticated author and origin metadata. Large-round reversal v1,
//! reversal patterns v2 and subsequent events v3 retain correction history;
//! subsequent events reconstruct the latest close/reopen of each boundary.
//! Relative-size
//! factor and threshold splitting v1 reconstruct party dimensions from original
//! legs and independently reproduce exact ratios and complete greedy windows.
//! Graph structuring v2 independently conserves both original leg margins in
//! every native-unit/legal-entity partition and reconstructs consecutive-gap
//! transfer chains from the complete all-date live posting population.
//! Unrecorded-liability v2 screens live Expense/Liability postings against the
//! authenticated document period's exclusive end, preserving original unit
//! scales and leg-order ties; it does not establish absence of a prior accrual.
//! LIBR v2 requires
//! its account/source handles and effective claim date, and reconstructs one native-unit/entity
//! stream under its declared intraday and replenishment laws. FIFO and LIFO v2
//! independently consume the older clean, source and newer clean money under
//! the same authenticated movement and intraday contract. Pro-rata v2 divides
//! withdrawals under the exact two-share LargestRemainder law. The cutoff selects
//! postings before reversal liveness
//! while the input commitment retains every visible entry at the frontier.
//! Replacement identities require a later authenticated reversal, replacement,
//! or non-migration settlement reference; the ambiguous historical key namespace
//! is never inferred from producer output or an unreferenced payload.
//! It proves the statistical computation and decision-card encoding, not fraud,
//! approval admission, policy activation, or authenticity of source documents.

use std::collections::{BTreeMap, BTreeSet};

use super::{MAX_REPORT_BUNDLE_BYTES, ReportError, failed, text};
use crate::blake3::hash_parts;
use crate::codec::{Reader, Writer};

mod account_screens;
mod aging;
mod balance_screens;
mod benford;
mod benford_digits;
pub(super) mod calibration;
pub(super) mod cash_flow_solvency;
mod correction_history;
mod coverage;
mod cutoff;
mod different_dates;
mod duplicates;
pub(super) mod intercompany;
mod jet;
mod journal_metadata;
mod libr;
mod number_analytics;
mod ordered;
mod parameters;
pub(super) mod party_graph;
pub(super) mod ponzi;
mod post_closing;
mod pro_rata;
mod round_density;
mod round_trips;
mod statistic;
mod structuring;
mod temporal_graph;
#[cfg(test)]
pub(crate) mod tests;
mod unusual_accounts;
pub(super) mod valuation;
mod wire;
pub(super) use post_closing::period_transitions;

pub use calibration::VerifiedProcedureCalibration;
pub use coverage::{VerifiedProcedureCoverage, VerifiedRecordKind};
pub use parameters::VerifiedProcedureParameters;
pub use statistic::{VerifiedProcedureFinding, VerifiedProcedureStatistic};
pub(super) use wire::{decode, recognizes};

use duplicates::{DuplicateLineage, exact_duplicates};
use statistic::party_citations;
use wire::{candidate, coordinate, cutoff, finding, input_handles, parameters};

const FORMAT: &[u8] = b"fa:procedure-certificate:v1";
const EXTENDED_FORMAT: &[u8] = b"fa:procedure-certificate:v2";
/// Issued before a run stated its coverage, and still replayed as it was.
const OUTPUT_FORMAT: &[u8] = b"fa:procedure-output:v1";
/// Ends with the cited threshold document, if there is one, and what the run
/// had to test.
pub(super) const OUTPUT_FORMAT_V2: &[u8] = b"fa:procedure-output:v2";
const DIGEST_DOMAIN: &[u8] = b"fa:procedure-certificate-digest:v1";
const MAX_OUTPUT: usize = 32 * 1024 * 1024;
const MAX_FINDINGS: usize = 100_000;
const MAX_CITES: usize = 4096;

pub(super) struct Certificate<'a> {
    pub source: &'a [u8],
    pub registry_digest: [u8; 32],
    pub output: &'a [u8],
    pub digest: [u8; 32],
    pub parameters: VerifiedProcedureParameters,
    pub version: u16,
    pub(super) book: [u8; 16],
    pub(super) known_at: u64,
    pub(super) effective_through: Option<i32>,
}

impl Certificate<'_> {
    pub(super) fn is_output_v2(&self) -> bool {
        let len = (OUTPUT_FORMAT_V2.len() as u32).to_le_bytes();
        self.output.starts_with(&len)
            && self.output.get(4..4 + OUTPUT_FORMAT_V2.len()) == Some(OUTPUT_FORMAT_V2)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedProcedure {
    pub procedure: String,
    pub version: u16,
    pub book_id: [u8; 16],
    pub known_at: u64,
    /// Inclusive effective-date selection, independently applied before
    /// reversal liveness. Controls remain part of the authenticated population.
    pub effective_through: Option<i32>,
    pub parameters: VerifiedProcedureParameters,
    /// Every visible entry, including controls, reservations and reversals.
    pub population: u64,
    /// Registered entry-work charges. Most profiles visit live postings;
    /// correction-history profiles visit the complete recorded population.
    pub live_entries: u64,
    pub live_legs: u64,
    /// Reconstructed native comparison charges, including correction lineage.
    pub comparisons: u64,
    pub findings: Vec<VerifiedProcedureFinding>,
    /// Independently reconstructed from original scheduled legs, even for
    /// scopes with no breach. Absent on the unscheduled book screen.
    pub liquidity_envelopes: Option<crate::solvency::VerifiedLiquidityEnvelopes>,
    pub parameters_digest: [u8; 32],
    pub inputs_digest: [u8; 32],
    pub findings_digest: [u8; 32],
    /// Bound to the disclosed SoD policy bytes, not proof of its activation.
    pub policy_oid: [u8; 32],
    pub decision_card: Vec<u8>,
    pub decision_card_digest: [u8; 32],
    /// Verified calibration provenance derived from the decision card and any
    /// retained `fa:threshold-card:v1` document (`fa-r8zg.20`).
    pub calibration: VerifiedProcedureCalibration,
    /// Whether the run had anything to test. `None` for a certificate issued
    /// before coverage was recorded: nothing is inferred for it.
    pub coverage: Option<VerifiedProcedureCoverage>,
}

/// Honest warning attached whenever a retained `FADC` v1 decision card is
/// verified (`fa-r8zg.20`, matching `fa procedure`).
pub const LEGACY_V1_DECISION_CARD_WARNING: &str = "note: retained v1 decision-card label `split_conformal_calibrated` did not reflect split-conformal calibration";

impl VerifiedProcedure {
    /// Wire version (`1` for legacy `FADC` v1, `2` for `FADC` v2) decoded from `decision_card`.
    #[must_use]
    pub fn decision_card_version(&self) -> Option<u16> {
        if self.decision_card.len() >= 6 && &self.decision_card[..4] == b"FADC" {
            Some(u16::from_le_bytes([
                self.decision_card[4],
                self.decision_card[5],
            ]))
        } else {
            None
        }
    }

    /// Warning emitted for legacy `FADC` v1 decision cards (`None` for `FADC` v2).
    #[must_use]
    pub fn legacy_v1_calibration_warning(&self) -> Option<&'static str> {
        (self.decision_card_version() == Some(1)).then_some(LEGACY_V1_DECISION_CARD_WARNING)
    }
}

/// A posting's period resolved from authenticated declarations and its
/// canonical period discriminator, never the mutable period projection.
#[derive(Clone)]
pub(super) struct EntryPeriod {
    pub code: String,
    pub effective: i32,
    pub end: i32,
    pub document: Option<DocumentPeriod>,
}

/// The document date is authenticated even when its fiscal year has not been
/// declared. Missing period coverage is refused only for a live posting.
#[derive(Clone)]
pub(super) struct DocumentPeriod {
    pub date: i32,
    pub code: Option<String>,
    pub end: Option<i32>,
}

/// A period transition decoded from its original control payload and checked
/// against the complete historical period state, never a mutable projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PeriodTransition {
    pub period: String,
    pub to: u8,
}

/// Authenticated entry facts, selected at the certificate's exact frontier.
#[derive(Clone)]
pub(super) struct Entry {
    pub identity: u128,
    pub digest: [u8; 32],
    pub recorded_at: u64,
    pub effective: Option<i32>,
    pub class: u16,
    pub legs: Vec<(u32, i128)>,
    /// Account and debit/credit identity, in the same original leg order.
    pub leg_accounts: Vec<(u128, bool)>,
    pub supersession: Vec<(u128, [u8; 32], u8)>,
    /// EntryRefs from authenticated application payloads, not output rows.
    pub settlements: Vec<(u128, [u8; 32])>,
    pub period: Option<EntryPeriod>,
    pub transition: Option<PeriodTransition>,
}

/// Original-leg tracing and graph metadata from the complete authenticated source.
#[derive(Clone, Default)]
pub(super) struct TraceContext {
    pub account_normal_balances: BTreeMap<u128, u8>,
    pub entries: BTreeMap<u128, TraceEntryFacts>,
    /// Each later precision version of a unit and the version it replaced,
    /// from the journaled cutovers.
    pub unit_predecessors: BTreeMap<u32, u32>,
    /// Complete Party declarations and original dimension lists, only for
    /// the investor profile; no identity is taken from a producer finding.
    pub investors: Option<ponzi::Context>,
    /// PAID keeps raw party cardinality and its own dimension binding law.
    pub paid: Option<party_graph::Context>,
    /// Original inline maturity bytes, application legs and recorded intake.
    pub cash_flow: Option<cash_flow_solvency::Context>,
    /// Dated account valuations and their authenticated evidence intake.
    pub valuations: Option<valuation::Context>,
}

#[derive(Clone, Default)]
pub(super) struct TraceEntryFacts {
    /// All legal-entity values per original leg; live replay rejects duplicates.
    pub entities: Vec<Vec<u128>>,
    /// Original evidence OIDs, never inferred from findings or document text.
    pub evidence: BTreeSet<[u8; 32]>,
}

/// Observed principal and source kind from each immutable entry payload.
/// These facts do not assert current authority or prove rule execution.
#[derive(Clone, Copy)]
pub(super) struct EntryFacts {
    pub principal: u128,
    pub origin: u8,
}

pub(super) struct Registry {
    pub unit_scales: BTreeMap<u32, u8>,
    pub unit_currencies: BTreeMap<u32, u16>,
    /// From authenticated historical chart controls, populated after replay.
    pub account_types: BTreeMap<u128, u8>,
    pub account_codes: BTreeMap<u128, String>,
    /// Assignments replayed from immutable controls at the historical frontier.
    pub account_roles: BTreeMap<u128, BTreeSet<String>>,
    /// First party dimension on each original leg, independently decoded from
    /// authenticated payloads. Empty for procedures that do not need parties.
    pub leg_parties: BTreeMap<u128, Vec<Option<u128>>>,
    pub entry_facts: BTreeMap<u128, EntryFacts>,
    pub trace: Option<TraceContext>,
    /// The independently replayed historical residuals for aging, never
    /// native witness rows or producer-supplied bucket totals.
    pub open_items: Option<Vec<super::open_items::VerifiedOpenItem>>,
    pub policy_oid: [u8; 32],
}

fn framed_hash(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    hash_parts(domain, &[&(bytes.len() as u32).to_le_bytes(), bytes])
}

fn in_window(entry: &Entry, effective_through: Option<i32>) -> bool {
    !entry.legs.is_empty()
        && entry.class != 2
        && effective_through.is_none_or(|through| {
            entry
                .effective
                .is_some_and(|effective| effective <= through)
        })
}

/// Since 2026-10-17 (commit 45d978b3) a Replacement is named
/// `H("fa:vid:replacement:v1" || target)`; before that, by its caller's key,
/// and the signed payload does not say which. The verifier names it by its
/// signed target, never by the producer's output, and
/// [`refuse_key_named_references`] refuses a signed reference to the old name.
/// What that leaves unproven: a book holding an unreferenced replacement from
/// before that date, exported by a producer that hides it, has the entry named
/// by today's rule. Its amounts, digests, dates and lineage are authenticated
/// either way. Check every replacement's lineage in the complete recorded
/// population, even when a date filter or a later reversal removes it from the
/// finding stream.
fn replacement_history(entries: &[Entry]) -> Result<(), ReportError> {
    if !entries
        .iter()
        .any(|entry| entry.class == 5 || entry.supersession.iter().any(|(_, _, kind)| *kind == 2))
    {
        return Ok(());
    }
    let mut identities = BTreeMap::new();
    let mut reversals = BTreeMap::new();
    for entry in entries {
        if identities.insert(entry.identity, entry).is_some() {
            return Err(failed("procedure_lineage", "duplicate entry identity"));
        }
        if entry.class != 5 && entry.supersession.iter().any(|(_, _, kind)| *kind == 2) {
            return Err(failed(
                "procedure_profile",
                "Replaces requires a Replacement entry",
            ));
        }
        if entry.class == 4 {
            for &(target, digest, kind) in &entry.supersession {
                if kind == 1
                    && reversals
                        .insert(target, (digest, entry.recorded_at))
                        .is_some()
                {
                    return Err(failed(
                        "procedure_lineage",
                        "entry has more than one reversal",
                    ));
                }
            }
        }
    }
    for entry in entries.iter().filter(|entry| entry.class == 5) {
        let [(target, digest, 2)] = entry.supersession.as_slice() else {
            return Err(failed(
                "procedure_lineage",
                "replacement requires exactly one Replaces target",
            ));
        };
        let expected = hash_parts(b"fa:vid:replacement:v1", &[&target.to_le_bytes()]);
        if entry.identity.to_le_bytes() != expected[..16] {
            return Err(failed(
                "procedure_profile",
                "a replacement's identity is the one its signed target gives it",
            ));
        }
        let original = identities
            .get(target)
            .ok_or_else(|| failed("procedure_lineage", "replacement target is absent"))?;
        if original.digest != *digest
            || original.recorded_at >= entry.recorded_at
            || original.class == 2
            || original.legs.is_empty()
            || entry.legs.is_empty()
            || reversals.get(target) != Some(&(*digest, entry.recorded_at))
        {
            return Err(failed(
                "procedure_lineage",
                "replacement requires its earlier posted target and same-commit paired reversal",
            ));
        }
    }
    Ok(())
}

/// Each Replacement's name by its caller's key, the name such entries had
/// before 2026-10-17, where it is no entry's identity in the prefix. `names`
/// pairs every entry's identity with its key name (Replacements only).
pub(super) fn replacement_key_names(
    names: impl IntoIterator<Item = (u128, Option<u128>)> + Clone,
) -> BTreeSet<u128> {
    let identities: BTreeSet<u128> = names
        .clone()
        .into_iter()
        .map(|(identity, _)| identity)
        .collect();
    names
        .into_iter()
        .filter_map(|(_, key_name)| key_name)
        .filter(|name| !identities.contains(name))
        .collect()
}

/// Refuse a population in which a signed reference (a supersession target or
/// a settlement) names a Replacement by its caller's key. `key_names` comes
/// from [`replacement_key_names`] over the authenticated payloads. Such a book
/// names its corrections by the old rule, and replaying it under the new one
/// would cite entries the book does not know.
pub(super) fn refuse_key_named_references(
    entries: &[Entry],
    key_names: &BTreeSet<u128>,
) -> Result<(), ReportError> {
    let named = entries.iter().find_map(|entry| {
        entry
            .supersession
            .iter()
            .map(|(target, _, _)| target)
            .chain(entry.settlements.iter().map(|(target, _)| target))
            .find(|target| key_names.contains(*target))
    });
    match named {
        Some(target) => Err(failed(
            "procedure_identity",
            format!(
                "a signed reference names replacement {target:032x} by its caller's key, as books did before 2026-10-17; portable procedure replay names a replacement by its target"
            ),
        )),
        None => Ok(()),
    }
}

/// Independent retained `FADC` v1 threshold law (historical certificates only).
/// The policy epoch is a disclosed identifier; nothing here claims that its
/// approval rules admitted entries, and the v1 `split_conformal_calibrated`
/// label did not reflect split-conformal calibration (`fa-r8zg.20`).
fn decision_card_v1(
    policy_oid: &[u8; 32],
    profile: VerifiedProcedureParameters,
    version: u16,
    population: u64,
) -> Vec<u8> {
    let mut state = Writer::default();
    state
        .bytes(profile.id().as_bytes())
        .u16(version)
        .u64(population);
    parameters(&mut state, profile);
    let calibrated = population >= 100;
    let parameters = profile.parameters();
    let power = parameters.first().map_or(0, |(_, value)| *value);
    let mut w = Writer::default();
    w.fixed(b"FADC")
        .u16(1)
        .u8(1)
        .fixed(policy_oid)
        .u8(2)
        .bytes(&state.buf)
        .count(2);
    candidate(&mut w, b"registry_default", 0, 100);
    candidate(
        &mut w,
        b"split_conformal_calibrated",
        power,
        if calibrated { 250 } else { 0 },
    );
    w.count(parameters.len() + 1);
    for (parameter, value) in parameters {
        w.bytes(format!("param.{parameter}").as_bytes())
            .i128(value)
            .u8(0);
    }
    w.bytes(b"population").i128(i128::from(population)).u8(0);
    if calibrated {
        candidate(&mut w, b"split_conformal_calibrated", power, 250);
        w.fixed(&150i64.to_le_bytes()).fixed(&650i64.to_le_bytes());
    } else {
        candidate(&mut w, b"registry_default", 0, 0);
        w.fixed(&(-200i64).to_le_bytes())
            .fixed(&2200i64.to_le_bytes());
    }
    candidate(&mut w, b"registry_default", 0, 0);
    if calibrated {
        w.u8(6).bytes(b"split_conformal_calibrated");
    } else {
        w.u8(3).u64(2400).u64(1500);
    }
    w.buf
}

/// Independent `FADC` v2 uncalibrated threshold law (`fa-r8zg.20`): without
/// verified split-conformal calibration evidence in the bundle, `registry_default`
/// is the sole candidate and `Uncalibrated` (tag 7) is the sole reason at every
/// population size.
fn decision_card_v2_uncalibrated(
    policy_oid: &[u8; 32],
    profile: VerifiedProcedureParameters,
    version: u16,
    population: u64,
) -> Vec<u8> {
    let mut state = Writer::default();
    state
        .bytes(profile.id().as_bytes())
        .u16(version)
        .u64(population);
    parameters(&mut state, profile);
    let mut features: Vec<(String, i128)> = profile
        .parameters()
        .into_iter()
        .map(|(p, v)| (format!("param.{p}"), v))
        .collect();
    features.push(("population".into(), i128::from(population)));
    features.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));

    let mut w = Writer::default();
    w.fixed(b"FADC")
        .u16(2)
        .u8(1)
        .fixed(policy_oid)
        .u8(2)
        .bytes(&state.buf)
        .count(1);
    candidate(&mut w, b"registry_default", 0, 100);
    w.count(features.len());
    for (name, value) in features {
        w.bytes(name.as_bytes()).i128(value).u8(0);
    }
    candidate(&mut w, b"registry_default", 0, 0);
    w.fixed(&0i64.to_le_bytes()).fixed(&0i64.to_le_bytes());
    candidate(&mut w, b"registry_default", 0, 0);
    w.u8(7); // DecisionReason::Uncalibrated
    w.u8(0); // cited_threshold_card = None
    w.buf
}

type DecisionCardTail<'a> = (u16, &'a [u8], [u8; 32], Option<(u8, &'a [u8])>);

fn inspect_output_decision_card(
    output: &[u8],
    prefix_len: usize,
    output_v2: bool,
) -> Result<DecisionCardTail<'_>, ReportError> {
    let Some(tail) = output.get(prefix_len..) else {
        return Err(failed(
            "procedure_recomputation",
            "procedure output truncated before decision card",
        ));
    };
    let mut r = Reader::new(tail);
    let card_bytes = r.bytes(MAX_OUTPUT, "procedure.decision_card")?;
    let card_digest = r.fixed::<32>("procedure.decision_card_digest")?;
    let threshold_card = if !output_v2 {
        r.finish("procedure decision card tail")?;
        None
    } else if r.present("procedure.threshold_card_presence")? {
        let doc_kind = r.u8("procedure.threshold_card_kind")?;
        let raw_card = r.bytes(MAX_OUTPUT, "procedure.threshold_card")?;
        Some((doc_kind, raw_card))
    } else {
        None
    };
    // What follows in v2 is the coverage. It is compared with the recount, not
    // read.
    if card_bytes.len() < 6 || &card_bytes[..4] != b"FADC" {
        return Err(failed(
            "procedure_calibration",
            "procedure decision card lacks FADC header",
        ));
    }
    let version = u16::from_le_bytes([card_bytes[4], card_bytes[5]]);
    Ok((version, card_bytes, card_digest, threshold_card))
}

/// Memoized parity traversal: a long reversal chain is linear work, not a
/// quadratic walk for every entry, and cycles are rejected without recursion.
fn liveness(
    entries: &[Entry],
    effective_through: Option<i32>,
) -> Result<BTreeMap<u128, bool>, ReportError> {
    let selected = |entry: &&Entry| in_window(entry, effective_through);
    let mut identities = BTreeMap::new();
    let mut reversed_by = BTreeMap::new();
    for entry in entries {
        if identities.insert(entry.identity, entry).is_some() {
            return Err(failed("procedure_lineage", "duplicate entry identity"));
        }
    }
    for entry in entries.iter().filter(selected) {
        if entry.class == 4 {
            let [(target, digest, 1)] = entry.supersession.as_slice() else {
                return Err(failed(
                    "procedure_lineage",
                    "reversal requires exactly one Reverses target",
                ));
            };
            let original = identities
                .get(target)
                .ok_or_else(|| failed("procedure_lineage", "reversal target is absent"))?;
            if original.digest != *digest
                || original.recorded_at > entry.recorded_at
                || original.class == 2
                || original.legs.is_empty()
                || reversed_by.insert(*target, entry.identity).is_some()
            {
                return Err(failed(
                    "procedure_lineage",
                    "invalid or duplicate reversal target",
                ));
            }
        }
    }
    let mut live = BTreeMap::new();
    for entry in entries.iter().filter(selected) {
        if live.contains_key(&entry.identity) {
            continue;
        }
        let mut path = Vec::new();
        let mut visiting = BTreeSet::new();
        let mut current = entry.identity;
        let mut parity = loop {
            if let Some(value) = live.get(&current) {
                break *value;
            }
            if !visiting.insert(current) {
                return Err(failed("procedure_lineage", "reversal lineage cycles"));
            }
            path.push(current);
            match reversed_by.get(&current) {
                Some(next) => current = *next,
                None => break true,
            }
        };
        // A previously memoized endpoint was not appended to path; an
        // unvisited terminal was. Toggle once before the former's predecessor.
        if live.contains_key(&current) {
            parity = !parity;
        }
        for identity in path.into_iter().rev() {
            live.insert(identity, parity);
            parity = !parity;
        }
    }
    Ok(live)
}

#[cfg(test)]
pub(super) fn replay(
    request: &Certificate<'_>,
    book: [u8; 16],
    known_at: u64,
    entries: Vec<Entry>,
    registry: &Registry,
) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
    replay_with_receipts(
        request,
        book,
        known_at,
        entries,
        registry,
        &calibration::ReceiptIndex::unavailable,
    )
}

pub(super) fn replay_with_receipts(
    request: &Certificate<'_>,
    book: [u8; 16],
    known_at: u64,
    entries: Vec<Entry>,
    registry: &Registry,
    receipts: calibration::ReceiptSource<'_>,
) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
    if request.book != book || request.known_at != known_at {
        return Err(failed(
            "procedure_selection",
            "procedure and native source coordinates differ",
        ));
    }
    replay_request(request, entries, registry, None, receipts)
}

fn replay_request(
    request: &Certificate<'_>,
    entries: Vec<Entry>,
    registry: &Registry,
    intercompany: Option<&intercompany::Context>,
    receipts: calibration::ReceiptSource<'_>,
) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
    let output_v2 = request.is_output_v2();
    // A cited threshold must not have been fitted on the entries it judges.
    let tested: Vec<[u8; 32]> = if output_v2 {
        entries.iter().map(|entry| entry.digest).collect()
    } else {
        Vec::new()
    };
    let (mut verified, prefix_output) = recompute_with_format(
        request.book,
        request.known_at,
        request.version,
        request.effective_through,
        request.parameters,
        entries,
        registry,
        intercompany,
        None,
        if output_v2 {
            OUTPUT_FORMAT_V2
        } else {
            OUTPUT_FORMAT
        },
    )?;
    let output = finalize_decision_card_replay(
        request,
        &mut verified,
        prefix_output,
        registry,
        &tested,
        receipts,
    )?;
    Ok((verified, output))
}

fn finalize_decision_card_replay(
    request: &Certificate<'_>,
    verified: &mut VerifiedProcedure,
    prefix_output: Vec<u8>,
    registry: &Registry,
    tested: &[[u8; 32]],
    receipts: calibration::ReceiptSource<'_>,
) -> Result<Vec<u8>, ReportError> {
    if !request.output.starts_with(&prefix_output) {
        return Err(failed(
            "procedure_recomputation",
            "procedure population, work, findings, citations, digests or decision card differ from independent replay",
        ));
    }
    let output_v2 = request.is_output_v2();
    let (card_version, supplied_card, supplied_digest, threshold_card) =
        inspect_output_decision_card(request.output, prefix_output.len(), output_v2)?;
    if output_v2 && card_version != 2 {
        return Err(failed(
            "procedure_calibration",
            "fa:procedure-output:v2 requires an FADC v2 decision card",
        ));
    }
    let (expected_card, calibration) = if let Some((card_kind, raw_card)) = threshold_card {
        calibration::verify_and_rebuild_decision_card(
            verified.book_id,
            &registry.policy_oid,
            verified.parameters,
            verified.version,
            verified.population,
            tested,
            card_kind,
            raw_card,
            &receipts()?,
        )?
    } else {
        match card_version {
            1 => (
                decision_card_v1(
                    &registry.policy_oid,
                    verified.parameters,
                    verified.version,
                    verified.population,
                ),
                VerifiedProcedureCalibration::LegacyV1,
            ),
            2 => (
                decision_card_v2_uncalibrated(
                    &registry.policy_oid,
                    verified.parameters,
                    verified.version,
                    verified.population,
                ),
                VerifiedProcedureCalibration::Uncalibrated,
            ),
            _ => {
                return Err(failed(
                    "procedure_calibration",
                    "unsupported FADC decision card version",
                ));
            }
        }
    };
    let expected_digest = framed_hash(b"fa:decision-card:v1", &expected_card);
    if supplied_card != expected_card.as_slice() || supplied_digest != expected_digest {
        let claims_calibration = supplied_card
            .windows(b"split_conformal_calibrated".len())
            .any(|w| w == b"split_conformal_calibrated");
        if card_version == 2 && claims_calibration {
            return Err(failed(
                "procedure_calibration",
                "forged or unbacked split_conformal_calibrated claim in FADC v2 decision card",
            ));
        }
        return Err(failed(
            "procedure_recomputation",
            "procedure decision card or digest differs from independent replay",
        ));
    }
    verified.decision_card = expected_card;
    verified.decision_card_digest = expected_digest;
    verified.calibration = calibration;
    let mut output = Writer { buf: prefix_output };
    after_findings(&mut output, verified, threshold_card);
    if output.buf != request.output {
        // Everything before the coverage has already been compared.
        return Err(match &verified.coverage {
            Some(coverage) => failed(
                "procedure_coverage",
                format!(
                    "the certificate states other coverage than the journal shows: this run is `{}`",
                    coverage.outcome()
                ),
            ),
            None => failed(
                "procedure_recomputation",
                "procedure population, work, findings, citations, digests or decision card differ from independent replay",
            ),
        });
    }
    Ok(output.buf)
}

/// The end of a procedure output: its decision card and, since v2, the cited
/// threshold document and the coverage.
fn after_findings(
    output: &mut Writer,
    verified: &VerifiedProcedure,
    threshold_card: Option<(u8, &[u8])>,
) {
    output
        .bytes(&verified.decision_card)
        .fixed(&verified.decision_card_digest);
    let Some(coverage) = &verified.coverage else {
        return;
    };
    match threshold_card {
        Some((kind, card)) => output.u8(1).u8(kind).bytes(card),
        None => output.u8(0),
    };
    coverage.encode(output);
}

/// The intercompany profile retains literal declaration and leg metadata
/// independently of the general procedure input commitment.
#[cfg(test)]
pub(super) fn replay_intercompany(
    request: &Certificate<'_>,
    book: [u8; 16],
    known_at: u64,
    entries: Vec<Entry>,
    registry: &Registry,
    context: &intercompany::Context,
) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
    replay_intercompany_with_receipts(
        request,
        book,
        known_at,
        entries,
        registry,
        context,
        &calibration::ReceiptIndex::unavailable,
    )
}

pub(super) fn replay_intercompany_with_receipts(
    request: &Certificate<'_>,
    book: [u8; 16],
    known_at: u64,
    entries: Vec<Entry>,
    registry: &Registry,
    context: &intercompany::Context,
    receipts: calibration::ReceiptSource<'_>,
) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
    if request.book != book
        || request.known_at != known_at
        || !request.parameters.is_intercompany()
        || request.version != 3
    {
        return Err(failed(
            "procedure_selection",
            "intercompany profile or native coordinates differ",
        ));
    }
    replay_request(request, entries, registry, Some(context), receipts)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn recompute_prefix_for_test(
    book: [u8; 16],
    known_at: u64,
    version: u16,
    effective_through: Option<i32>,
    profile: VerifiedProcedureParameters,
    entries: Vec<Entry>,
    registry: &Registry,
    output_format: &[u8],
) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
    recompute_with_format(
        book,
        known_at,
        version,
        effective_through,
        profile,
        entries,
        registry,
        None,
        None,
        output_format,
    )
}

#[cfg(test)]
fn recompute_version(
    book: [u8; 16],
    known_at: u64,
    version: u16,
    effective_through: Option<i32>,
    profile: VerifiedProcedureParameters,
    entries: Vec<Entry>,
    registry: &Registry,
) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
    recompute_with_intercompany(
        book,
        known_at,
        version,
        effective_through,
        profile,
        entries,
        registry,
        None,
        Some(2),
    )
}

#[cfg(test)]
fn recompute_version_v1(
    book: [u8; 16],
    known_at: u64,
    version: u16,
    effective_through: Option<i32>,
    profile: VerifiedProcedureParameters,
    entries: Vec<Entry>,
    registry: &Registry,
) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
    recompute_with_intercompany(
        book,
        known_at,
        version,
        effective_through,
        profile,
        entries,
        registry,
        None,
        Some(1),
    )
}

// Preserve the existing retained-profile test/replay signature while adding its optional source facts.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn recompute_with_intercompany(
    book: [u8; 16],
    known_at: u64,
    version: u16,
    effective_through: Option<i32>,
    profile: VerifiedProcedureParameters,
    entries: Vec<Entry>,
    registry: &Registry,
    intercompany: Option<&intercompany::Context>,
    card_version: Option<u16>,
) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
    recompute_with_format(
        book,
        known_at,
        version,
        effective_through,
        profile,
        entries,
        registry,
        intercompany,
        card_version,
        OUTPUT_FORMAT,
    )
}

#[allow(clippy::too_many_arguments)]
fn recompute_with_format(
    book: [u8; 16],
    known_at: u64,
    version: u16,
    effective_through: Option<i32>,
    profile: VerifiedProcedureParameters,
    mut entries: Vec<Entry>,
    registry: &Registry,
    intercompany: Option<&intercompany::Context>,
    card_version: Option<u16>,
    output_format: &[u8],
) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
    replacement_history(&entries)?;
    entries.sort_unstable_by_key(|entry| entry.identity);
    let live = liveness(&entries, effective_through)?;
    // Match native selection: every unreversed in-window replacement hides
    // its target, even if that replacing entry is itself superseded later.
    let replaced: BTreeSet<_> = entries
        .iter()
        .filter(|entry| {
            in_window(entry, effective_through)
                && live.get(&entry.identity).copied().unwrap_or(false)
        })
        .flat_map(|entry| {
            entry
                .supersession
                .iter()
                .filter(|(_, _, kind)| *kind == 2)
                .map(|(target, _, _)| *target)
        })
        .collect();
    let population = entries.len() as u64;
    let mut inputs = Writer::default();
    inputs.u64(known_at);
    cutoff(&mut inputs, effective_through);
    inputs.count(entries.len());
    for entry in &entries {
        inputs
            .u128(entry.identity)
            .fixed(&entry.digest)
            .u64(entry.recorded_at);
    }
    let inputs_digest = hash_parts(b"fa:lantern-inputs:v1", &[&inputs.buf]);
    let mut params = Writer::default();
    params.bytes(profile.id().as_bytes()).u16(version);
    parameters(&mut params, profile);
    input_handles(&mut params, profile);
    let parameters_digest = hash_parts(b"fa:lantern-parameters:v1", &[&params.buf]);
    let factor = match profile {
        VerifiedProcedureParameters::RoundAmounts { round_power } => 10i128
            .checked_pow(round_power)
            .ok_or_else(|| failed("procedure_arithmetic", "round factor overflow"))?,
        VerifiedProcedureParameters::PeriodEndTiming { .. }
        | VerifiedProcedureParameters::PostClosing
        | VerifiedProcedureParameters::Weekend
        | VerifiedProcedureParameters::SuspenseAging { .. }
        | VerifiedProcedureParameters::ExpenseCapitalization
        | VerifiedProcedureParameters::IntercompanyCoverage
        | VerifiedProcedureParameters::InventoryAging { .. }
        | VerifiedProcedureParameters::BalanceSheetSolvency { .. }
        | VerifiedProcedureParameters::CashFlowSolvency { .. }
        | VerifiedProcedureParameters::PonziNetInvestment { .. }
        | VerifiedProcedureParameters::PeriodBoundary
        | VerifiedProcedureParameters::UnrecordedLiabilities { .. }
        | VerifiedProcedureParameters::UnusualAccounts { .. }
        | VerifiedProcedureParameters::UnusualPreparers { .. }
        | VerifiedProcedureParameters::ManualVsRule { .. }
        | VerifiedProcedureParameters::LargeRoundReversals { .. }
        | VerifiedProcedureParameters::ReversalPatterns
        | VerifiedProcedureParameters::SubsequentEvents { .. }
        | VerifiedProcedureParameters::SameSameSame
        | VerifiedProcedureParameters::OpenItemsAging { .. }
        | VerifiedProcedureParameters::SameSameDifferent { .. }
        | VerifiedProcedureParameters::RoundAmountDensity { .. }
        | VerifiedProcedureParameters::RelativeSizeFactor { .. }
        | VerifiedProcedureParameters::ThresholdSplitting { .. }
        | VerifiedProcedureParameters::GraphStructuring { .. }
        | VerifiedProcedureParameters::GraphRoundTrips { .. }
        | VerifiedProcedureParameters::GraphCircularFlows { .. }
        | VerifiedProcedureParameters::GraphLayering { .. }
        | VerifiedProcedureParameters::GraphPartyCircularFlows { .. }
        | VerifiedProcedureParameters::GraphPartyLayering { .. }
        | VerifiedProcedureParameters::TraceLibr { .. }
        | VerifiedProcedureParameters::TraceFifo { .. }
        | VerifiedProcedureParameters::TraceLifo { .. }
        | VerifiedProcedureParameters::TraceProRata { .. }
        | VerifiedProcedureParameters::FirstDigit { .. }
        | VerifiedProcedureParameters::SecondDigit { .. }
        | VerifiedProcedureParameters::FirstTwoDigits { .. } => 1,
    };
    let mut live_entries = 0u64;
    let mut live_legs = 0u64;
    let (first_closes, mut comparisons) = if profile == VerifiedProcedureParameters::PostClosing {
        post_closing::first_closes(&entries)?
    } else {
        (BTreeMap::new(), 0)
    };
    let mut grouped_population = Vec::new();
    let mut findings = Vec::new();
    let mut observed = coverage::Observed::default();
    for entry in &entries {
        if entry.legs.is_empty()
            || matches!(entry.class, 2 | 4)
            || !live.get(&entry.identity).copied().unwrap_or(false)
            || replaced.contains(&entry.identity)
        {
            continue;
        }
        live_entries += 1;
        observed.posting(entry, registry);
        let finding = match profile {
            VerifiedProcedureParameters::RoundAmounts { round_power } => {
                let mut round_legs = Vec::new();
                for (ordinal, (unit, mantissa)) in entry.legs.iter().enumerate() {
                    live_legs += 1;
                    let scale = registry.unit_scales.get(unit).ok_or_else(|| {
                        failed("procedure_units", "posting uses an unregistered unit")
                    })?;
                    let base = 10i128
                        .checked_pow(u32::from(*scale))
                        .and_then(|one| one.checked_mul(factor))
                        .ok_or_else(|| {
                            failed(
                                "procedure_arithmetic",
                                "round base exceeds exact i128 arithmetic",
                            )
                        })?;
                    if *mantissa != 0 && mantissa.checked_rem(base) == Some(0) {
                        round_legs.push(u16::try_from(ordinal).map_err(|_| {
                            failed("bounded_input", "procedure leg ordinal exceeds u16")
                        })?);
                    }
                }
                if round_legs.len() >= MAX_CITES {
                    return Err(failed(
                        "bounded_input",
                        "procedure entry and leg citations exceed 4096",
                    ));
                }
                if round_legs.is_empty() {
                    None
                } else {
                    Some(VerifiedProcedureFinding {
                        entry: Some(entry.identity),
                        severity: if round_legs.len() == entry.legs.len() {
                            2
                        } else {
                            1
                        },
                        narrative: format!(
                            "{} of {} legs are whole multiples of 10^{} units",
                            round_legs.len(),
                            entry.legs.len(),
                            round_power
                        ),
                        statistic: VerifiedProcedureStatistic::RoundLegs {
                            ordinals: round_legs,
                        },
                        population: 0,
                    })
                }
            }
            VerifiedProcedureParameters::PeriodEndTiming { window_days } => {
                let period = entry.period.as_ref().ok_or_else(|| {
                    failed(
                        "procedure_period",
                        "a live posting has no authenticated period",
                    )
                })?;
                // Widen before subtraction: every civil-day value is exact,
                // including periods near either end of the i32 day range.
                let days = i64::from(period.end) - 1 - i64::from(period.effective);
                if days < 0 || days >= i64::from(window_days) {
                    None
                } else {
                    let days = u32::try_from(days).map_err(|_| {
                        failed("procedure_arithmetic", "period-end distance exceeds u32")
                    })?;
                    Some(VerifiedProcedureFinding {
                        entry: Some(entry.identity),
                        severity: 1,
                        statistic: VerifiedProcedureStatistic::DaysToPeriodEnd {
                            period: period.code.clone(),
                            days,
                        },
                        population: 0,
                        narrative: format!(
                            "effective {days} day(s) before the period's last day (window {window_days})"
                        ),
                    })
                }
            }
            VerifiedProcedureParameters::PostClosing => {
                post_closing::finding(entry, &first_closes)?
            }
            VerifiedProcedureParameters::SameSameSame
            | VerifiedProcedureParameters::Weekend
            | VerifiedProcedureParameters::SuspenseAging { .. }
            | VerifiedProcedureParameters::ExpenseCapitalization
            | VerifiedProcedureParameters::IntercompanyCoverage
            | VerifiedProcedureParameters::InventoryAging { .. }
            | VerifiedProcedureParameters::BalanceSheetSolvency { .. }
            | VerifiedProcedureParameters::CashFlowSolvency { .. }
            | VerifiedProcedureParameters::PonziNetInvestment { .. }
            | VerifiedProcedureParameters::PeriodBoundary
            | VerifiedProcedureParameters::UnrecordedLiabilities { .. }
            | VerifiedProcedureParameters::OpenItemsAging { .. }
            | VerifiedProcedureParameters::UnusualAccounts { .. }
            | VerifiedProcedureParameters::UnusualPreparers { .. }
            | VerifiedProcedureParameters::ManualVsRule { .. }
            | VerifiedProcedureParameters::LargeRoundReversals { .. }
            | VerifiedProcedureParameters::ReversalPatterns
            | VerifiedProcedureParameters::SubsequentEvents { .. }
            | VerifiedProcedureParameters::SameSameDifferent { .. }
            | VerifiedProcedureParameters::RoundAmountDensity { .. }
            | VerifiedProcedureParameters::RelativeSizeFactor { .. }
            | VerifiedProcedureParameters::ThresholdSplitting { .. }
            | VerifiedProcedureParameters::GraphStructuring { .. }
            | VerifiedProcedureParameters::GraphRoundTrips { .. }
            | VerifiedProcedureParameters::GraphCircularFlows { .. }
            | VerifiedProcedureParameters::GraphLayering { .. }
            | VerifiedProcedureParameters::GraphPartyCircularFlows { .. }
            | VerifiedProcedureParameters::GraphPartyLayering { .. }
            | VerifiedProcedureParameters::TraceLibr { .. }
            | VerifiedProcedureParameters::TraceFifo { .. }
            | VerifiedProcedureParameters::TraceLifo { .. }
            | VerifiedProcedureParameters::TraceProRata { .. }
            | VerifiedProcedureParameters::FirstDigit { .. }
            | VerifiedProcedureParameters::SecondDigit { .. }
            | VerifiedProcedureParameters::FirstTwoDigits { .. } => {
                grouped_population.push(entry);
                None
            }
        };
        if let Some(finding) = finding {
            if findings.len() >= MAX_FINDINGS {
                return Err(failed(
                    "bounded_input",
                    "procedure findings exceed the certificate bound",
                ));
            }
            findings.push(finding);
        }
    }
    let mut liquidity_envelopes = None;
    if profile == VerifiedProcedureParameters::SameSameSame {
        (findings, live_legs, comparisons) = exact_duplicates(&entries, &grouped_population)?;
    } else if profile == VerifiedProcedureParameters::Weekend {
        findings = journal_metadata::weekend(&grouped_population)?;
    } else if profile.is_intercompany() {
        let context = intercompany.ok_or_else(|| {
            failed(
                "procedure_intercompany",
                "authenticated intercompany context is absent",
            )
        })?;
        (findings, live_entries, live_legs, comparisons) = intercompany::replay(
            &entries,
            &grouped_population,
            effective_through,
            registry,
            context,
        )?;
    } else if profile.is_account_screen() {
        (findings, live_entries, live_legs, comparisons) = account_screens::replay(
            profile,
            &entries,
            &grouped_population,
            effective_through,
            registry,
        )?;
    } else if profile.is_balance_screen() {
        (
            (findings, live_entries, live_legs, comparisons),
            liquidity_envelopes,
        ) = balance_screens::replay(profile, &grouped_population, effective_through, registry)?;
    } else if let VerifiedProcedureParameters::PonziNetInvestment { cohort_window_days } = profile {
        (findings, live_legs, comparisons) =
            ponzi::replay(&grouped_population, cohort_window_days, registry)?;
    } else if profile == VerifiedProcedureParameters::PeriodBoundary {
        findings = cutoff::replay(&grouped_population)?;
    } else if let VerifiedProcedureParameters::UnrecordedLiabilities { window_days } = profile {
        (findings, live_legs) =
            cutoff::unrecorded_liabilities(&grouped_population, window_days, registry)?;
    } else if matches!(profile, VerifiedProcedureParameters::OpenItemsAging { .. }) {
        (findings, live_legs) = aging::replay(profile, effective_through, registry)?;
        live_entries = 0;
    } else if let VerifiedProcedureParameters::SameSameDifferent { window_days } = profile {
        (findings, live_legs, comparisons) =
            different_dates::replay(&entries, &grouped_population, window_days)?;
    } else if matches!(
        profile,
        VerifiedProcedureParameters::RoundAmountDensity { .. }
    ) {
        (findings, live_legs, comparisons) =
            round_density::replay(profile, &grouped_population, registry)?;
    } else if matches!(profile, VerifiedProcedureParameters::UnusualAccounts { .. }) {
        (findings, live_entries, live_legs, comparisons) =
            unusual_accounts::replay(profile, &grouped_population, registry)?;
    } else if profile.is_override_jet() {
        (findings, live_entries, live_legs, comparisons) =
            jet::replay(profile, &entries, &grouped_population, registry)?;
    } else if profile.is_correction_history() {
        (findings, live_entries, live_legs, comparisons) =
            correction_history::replay(profile, &entries, registry)?;
    } else if profile.is_number_analytics() {
        (findings, live_legs, comparisons) =
            number_analytics::replay(profile, &grouped_population, registry)?;
    } else if matches!(
        profile,
        VerifiedProcedureParameters::GraphStructuring { .. }
    ) {
        (findings, live_legs, comparisons) =
            structuring::replay(profile, &grouped_population, registry)?;
        // This native procedure charges each allocated flow leg and each
        // qualifying transfer, but no separate entry visits.
        live_entries = 0;
    } else if matches!(profile, VerifiedProcedureParameters::GraphRoundTrips { .. }) {
        (findings, live_legs, comparisons) =
            round_trips::replay(profile, &grouped_population, registry)?;
        live_entries = 0;
    } else if profile.is_temporal_graph() {
        (findings, live_legs, comparisons) =
            temporal_graph::replay(profile, &grouped_population, registry)?;
        live_entries = 0;
    } else if matches!(profile, VerifiedProcedureParameters::TraceLibr { .. }) {
        let (finding, legs, compared) =
            libr::replay(profile, effective_through, &grouped_population, registry)?;
        findings.push(finding);
        live_legs = legs;
        comparisons = compared;
    } else if matches!(
        profile,
        VerifiedProcedureParameters::TraceFifo { .. }
            | VerifiedProcedureParameters::TraceLifo { .. }
    ) {
        let (finding, legs, compared) =
            ordered::replay(profile, effective_through, &grouped_population, registry)?;
        findings.push(finding);
        live_legs = legs;
        comparisons = compared;
    } else if matches!(profile, VerifiedProcedureParameters::TraceProRata { .. }) {
        let (finding, legs, compared) =
            pro_rata::replay(profile, effective_through, &grouped_population, registry)?;
        findings.push(finding);
        live_legs = legs;
        comparisons = compared;
    } else if matches!(profile, VerifiedProcedureParameters::FirstDigit { .. }) {
        let (finding, legs) = benford::replay(profile, &grouped_population, registry)?;
        findings.push(finding);
        live_legs = legs;
    } else if matches!(
        profile,
        VerifiedProcedureParameters::SecondDigit { .. }
            | VerifiedProcedureParameters::FirstTwoDigits { .. }
    ) {
        let (finding, legs) = benford_digits::replay(profile, &grouped_population, registry)?;
        findings.push(finding);
        live_legs = legs;
    }
    let coverage = if output_format == OUTPUT_FORMAT_V2 {
        Some(observed.report(profile, &entries, registry)?)
    } else {
        None
    };
    if coverage
        .as_ref()
        .is_some_and(VerifiedProcedureCoverage::tested_nothing)
    {
        // The pass above still settles the counted work, but a run that had
        // nothing to test has nothing to report.
        findings.clear();
    }
    let statistic_population = match profile {
        VerifiedProcedureParameters::RoundAmounts { .. } => Some(live_legs),
        VerifiedProcedureParameters::PeriodEndTiming { .. }
        | VerifiedProcedureParameters::PostClosing
        | VerifiedProcedureParameters::Weekend
        | VerifiedProcedureParameters::SameSameSame
        | VerifiedProcedureParameters::SameSameDifferent { .. } => Some(live_entries),
        VerifiedProcedureParameters::FirstDigit { .. }
        | VerifiedProcedureParameters::SuspenseAging { .. }
        | VerifiedProcedureParameters::ExpenseCapitalization
        | VerifiedProcedureParameters::IntercompanyCoverage
        | VerifiedProcedureParameters::InventoryAging { .. }
        | VerifiedProcedureParameters::BalanceSheetSolvency { .. }
        | VerifiedProcedureParameters::CashFlowSolvency { .. }
        | VerifiedProcedureParameters::PonziNetInvestment { .. }
        | VerifiedProcedureParameters::PeriodBoundary
        | VerifiedProcedureParameters::UnrecordedLiabilities { .. }
        | VerifiedProcedureParameters::SecondDigit { .. }
        | VerifiedProcedureParameters::FirstTwoDigits { .. }
        | VerifiedProcedureParameters::UnusualAccounts { .. }
        | VerifiedProcedureParameters::UnusualPreparers { .. }
        | VerifiedProcedureParameters::ManualVsRule { .. }
        | VerifiedProcedureParameters::LargeRoundReversals { .. }
        | VerifiedProcedureParameters::ReversalPatterns
        | VerifiedProcedureParameters::SubsequentEvents { .. }
        | VerifiedProcedureParameters::RoundAmountDensity { .. }
        | VerifiedProcedureParameters::OpenItemsAging { .. }
        | VerifiedProcedureParameters::RelativeSizeFactor { .. }
        | VerifiedProcedureParameters::ThresholdSplitting { .. }
        | VerifiedProcedureParameters::GraphStructuring { .. }
        | VerifiedProcedureParameters::GraphRoundTrips { .. }
        | VerifiedProcedureParameters::GraphCircularFlows { .. }
        | VerifiedProcedureParameters::GraphLayering { .. }
        | VerifiedProcedureParameters::GraphPartyCircularFlows { .. }
        | VerifiedProcedureParameters::GraphPartyLayering { .. }
        | VerifiedProcedureParameters::TraceLibr { .. }
        | VerifiedProcedureParameters::TraceFifo { .. }
        | VerifiedProcedureParameters::TraceLifo { .. }
        | VerifiedProcedureParameters::TraceProRata { .. } => None,
    };
    if let Some(population) = statistic_population {
        for finding in &mut findings {
            finding.population = population;
        }
    }
    // Materialize ordering keys once: numeric groups may share the first
    // citation, and a complete prefix tie is resolved by the remaining cites.
    let mut keyed: Vec<_> = findings
        .into_iter()
        .map(|finding| (finding.citation_order(), finding))
        .collect();
    keyed.sort_by(|(a_cites, a), (b_cites, b)| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.statistic.value().cmp(&a.statistic.value()))
            .then_with(|| a_cites.cmp(b_cites))
            .then_with(|| a.narrative.cmp(&b.narrative))
    });
    let findings: Vec<_> = keyed.into_iter().map(|(_, finding)| finding).collect();
    let mut encoded_findings = Writer::default();
    encoded_findings.count(findings.len());
    for value in &findings {
        finding(&mut encoded_findings, value, profile, version)?;
        if encoded_findings.buf.len() > MAX_OUTPUT {
            return Err(failed("bounded_input", "procedure findings exceed 32 MiB"));
        }
    }
    let mut finding_inputs = Writer::default();
    finding_inputs
        .bytes(profile.id().as_bytes())
        .u16(version)
        .fixed(&parameters_digest)
        .fixed(&inputs_digest);
    coordinate(&mut finding_inputs, &book, known_at, effective_through);
    let findings_digest = hash_parts(
        b"fa:lantern-findings:v1",
        &[&finding_inputs.buf, &encoded_findings.buf],
    );
    let (decision_card, decision_card_digest) = match card_version {
        Some(1) => {
            let card = decision_card_v1(&registry.policy_oid, profile, version, population);
            let digest = framed_hash(b"fa:decision-card:v1", &card);
            (card, digest)
        }
        Some(2) => {
            let card =
                decision_card_v2_uncalibrated(&registry.policy_oid, profile, version, population);
            let digest = framed_hash(b"fa:decision-card:v1", &card);
            (card, digest)
        }
        None => (Vec::new(), [0u8; 32]),
        Some(_) => {
            return Err(failed(
                "procedure_calibration",
                "unsupported FADC decision card version",
            ));
        }
    };
    let mut output = Writer::default();
    output
        .bytes(output_format)
        .bytes(profile.id().as_bytes())
        .u16(version)
        .u8(0)
        .bytes(profile.evidence().as_bytes());
    coordinate(&mut output, &book, known_at, effective_through);
    parameters(&mut output, profile);
    input_handles(&mut output, profile);
    output
        .fixed(&parameters_digest)
        .fixed(&inputs_digest)
        .u64(population)
        .u64(live_entries)
        .u64(live_legs)
        .u64(comparisons)
        .fixed(&encoded_findings.buf)
        .fixed(&findings_digest);
    let verified = VerifiedProcedure {
        procedure: profile.id().into(),
        version,
        book_id: book,
        known_at,
        effective_through,
        parameters: profile,
        population,
        live_entries,
        live_legs,
        comparisons,
        findings,
        liquidity_envelopes,
        parameters_digest,
        inputs_digest,
        findings_digest,
        policy_oid: registry.policy_oid,
        decision_card,
        decision_card_digest,
        calibration: if card_version == Some(1) {
            VerifiedProcedureCalibration::LegacyV1
        } else {
            VerifiedProcedureCalibration::Uncalibrated
        },
        coverage,
    };
    if card_version.is_some() {
        after_findings(&mut output, &verified, None);
    }
    Ok((verified, output.buf))
}
