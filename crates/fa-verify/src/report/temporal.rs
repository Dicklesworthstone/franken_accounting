//! Independent tick-bucket resolution from every authenticated TimeControl
//! record at the certificate's retained observation frontier. These records
//! attest what the book observed, not physical commit times or external UTC.

use super::{ReportError, failed, metadata};
use crate::codec::Reader;
use crate::envelope::{KIND_ENTRY, LeafEnvelope};
use std::collections::BTreeSet;

/// Independent copy of `registries/limits.toml` `max_clock_skew_ns` (366 days).
const MAX_CLOCK_SKEW_NS: u64 = 31_622_400_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeObservation {
    pub recorded_at: u64,
    pub observed_utc_ns: u64,
    pub source: u8,
    pub monotonic_ok: bool,
}

/// The independently reconstructed instant selector. A missing upper tick
/// means an open bucket at `frontier`, never at the exporting book's later head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedInstantSelection {
    pub requested_utc_ns: u64,
    pub frontier: u64,
    pub resolved_seq: u64,
    pub lower: TimeObservation,
    pub upper: Option<TimeObservation>,
    pub lower_entry: u128,
    pub upper_entry: Option<u128>,
}

impl VerifiedInstantSelection {
    pub fn source_grade(&self) -> &'static str {
        let sources = [Some(self.lower.source), self.upper.map(|tick| tick.source)];
        if sources
            .iter()
            .flatten()
            .any(|source| !matches!(source, 0 | 3 | 4))
        {
            return "unsupported_source";
        }
        let corroborated =
            self.lower.monotonic_ok && self.upper.is_none_or(|tick| tick.monotonic_ok);
        // A command corroborates only its own two samples, so a bracket with
        // one of its ticks is graded as a command's. A tick a person
        // confirmed across a clock gap rests on that person's word.
        let confirmed = sources.contains(&Some(4));
        match (confirmed, sources.contains(&Some(3)), corroborated) {
            (true, _, true) => "corroborated_confirmed_clock",
            (true, _, false) => "uncorroborated_confirmed_clock",
            (false, false, true) => "corroborated_daemon_clock",
            (false, false, false) => "uncorroborated_daemon_clock",
            (false, true, true) => "corroborated_command_clock",
            (false, true, false) => "uncorroborated_command_clock",
        }
    }

    pub(super) fn read(r: &mut Reader<'_>) -> Result<Self, ReportError> {
        let requested_utc_ns = r.u64("time.requested_utc_ns")?;
        let frontier = r.u64("time.frontier")?;
        let resolved_seq = r.u64("time.resolved_seq")?;
        let lower = observation(r)?;
        let upper = if r.present("time.upper")? {
            Some(observation(r)?)
        } else {
            None
        };
        let lower_entry = r.u128("time.lower_entry")?;
        let upper_entry = if r.present("time.upper_entry")? {
            Some(r.u128("time.upper_entry")?)
        } else {
            None
        };
        Ok(Self {
            requested_utc_ns,
            frontier,
            resolved_seq,
            lower,
            upper,
            lower_entry,
            upper_entry,
        })
    }
}

fn observation(r: &mut Reader<'_>) -> Result<TimeObservation, ReportError> {
    Ok(TimeObservation {
        recorded_at: r.u64("time.tick.recorded_at")?,
        observed_utc_ns: r.u64("time.tick.observed_utc_ns")?,
        source: r.u8("time.tick.source")?,
        monotonic_ok: r.present("time.tick.monotonic_ok")?,
    })
}

/// The skew limit of plan §7.1a over the recorded ticks, in recorded order.
///
/// An ordinary tick (any source but 4) corroborates itself only within the
/// limit of the last corroborated tick, or of the latest tick while none is
/// corroborated: the kernel records a tick beyond it as uncorroborated
/// (`effective_monotonic_ok`, fa-psz). One marked corroborated anyway was
/// written by a changed producer, and would let a report claim a far-future
/// instant (fa-fgh6). The first tick has nothing to be measured against.
///
/// A person may confirm a tick (source 4) only where the book's clock had
/// stopped: the tick before it is uncorroborated and lies more than the skew
/// limit after the last corroborated one, and the confirmed tick follows it
/// by no more than that limit.
fn ticks_respect_skew_limit(ticks: &[(TimeObservation, u128)]) -> Result<(), ReportError> {
    let mut corroborated: Option<u64> = None;
    let mut latest: Option<u64> = None;
    for (tick, identity) in ticks {
        let within = |from: u64| {
            tick.observed_utc_ns
                .checked_sub(from)
                .is_some_and(|gap| (1..=MAX_CLOCK_SKEW_NS).contains(&gap))
        };
        let stopped = corroborated
            .zip(latest)
            .is_some_and(|(from, to)| to.saturating_sub(from) > MAX_CLOCK_SKEW_NS);
        if tick.source == 4 && !(stopped && latest.is_some_and(within)) {
            return Err(failed(
                "time_history",
                "a confirmed TimeEvidence tick does not close a clock gap",
            ));
        }
        if tick.source != 4
            && tick.monotonic_ok
            && corroborated
                .or(latest)
                .is_some_and(|from| tick.observed_utc_ns.saturating_sub(from) > MAX_CLOCK_SKEW_NS)
        {
            return Err(failed(
                "time_history",
                format!(
                    "TimeEvidence entry {identity:032x} is marked corroborated, but it lies more than the 366-day skew limit after the tick it follows"
                ),
            ));
        }
        latest = Some(tick.observed_utc_ns);
        if tick.monotonic_ok {
            corroborated = latest;
        }
    }
    Ok(())
}

/// Inputs have already passed complete-prefix membership and payload derivation.
/// No native read attestation or producer-supplied tick list is used here.
pub(super) fn verify(
    selection: &VerifiedInstantSelection,
    known_at: u64,
    checkpoint_through: u64,
    envelopes: &[LeafEnvelope],
    records: &[(usize, &[u8])],
) -> Result<(), ReportError> {
    if selection.frontier > checkpoint_through || known_at > selection.frontier {
        return Err(failed(
            "time_frontier",
            "the authenticated checkpoint must cover the complete observed time frontier",
        ));
    }
    let mut ticks = Vec::new();
    let mut identities = BTreeSet::new();
    let mut periods = metadata::Schema::default();
    for (envelope, (len, payload)) in envelopes.iter().zip(records) {
        if envelope.kind != KIND_ENTRY || envelope.commit_seq > selection.frontier {
            continue;
        }
        // Migration/genesis admission also reads a BookSpec root which the
        // current complete-prefix format does not authenticate. Never turn
        // missing migration policy evidence into an unrestricted instant read.
        if matches!(envelope.class, 12 | 22) {
            return Err(failed(
                "time_genesis_policy",
                "instant report bundles do not yet authenticate migration/genesis policy; use a sequence-selected certificate",
            ));
        }
        let info = metadata::entry_info(&payload[..*len], envelope)?;
        if let Some((13, body)) = info.schema {
            periods.apply(13, body, &envelope.book_id, envelope.commit_seq)?;
        }
        if let Some(tick) = info.time_tick {
            if !identities.insert(info.identity) {
                return Err(failed(
                    "time_history",
                    "duplicate TimeControl entry identity",
                ));
            }
            ticks.push((tick, info.identity));
        }
    }
    if periods.has_historical_periods() {
        return Err(failed(
            "time_genesis_policy",
            "historical-period instant admission requires authenticated book-genesis policy; use a sequence-selected certificate",
        ));
    }

    ticks_respect_skew_limit(&ticks)?;

    // A later corroborated observation can retire an earlier uncorroborated
    // forward jump. Compute the suffix minimum in linear work, then validate
    // the entire remaining history, including ticks beyond the requested bucket.
    let mut later_corroborated: Option<u64> = None;
    let mut active = Vec::with_capacity(ticks.len());
    for &(tick, identity) in ticks.iter().rev() {
        if tick.monotonic_ok {
            later_corroborated = Some(later_corroborated.map_or(tick.observed_utc_ns, |later| {
                later.min(tick.observed_utc_ns)
            }));
        } else if later_corroborated.is_some_and(|later| later <= tick.observed_utc_ns) {
            continue;
        }
        active.push((tick, identity));
    }
    active.reverse();

    let mut previous: Option<TimeObservation> = None;
    let mut lower = None;
    let mut upper = None;
    for (tick, identity) in active {
        if !matches!(tick.source, 0 | 3 | 4) {
            return Err(failed("time_history", "unsupported TimeEvidence source"));
        }
        if previous.is_some_and(|prior| {
            tick.recorded_at <= prior.recorded_at || tick.observed_utc_ns <= prior.observed_utc_ns
        }) {
            return Err(failed(
                "time_history",
                "active TimeEvidence sequences and observations must strictly increase",
            ));
        }
        previous = Some(tick);
        if tick.observed_utc_ns <= selection.requested_utc_ns {
            lower = Some((tick, identity));
        } else if upper.is_none() {
            upper = Some((tick, identity));
        }
    }
    let (lower, lower_entry) = lower.ok_or_else(|| {
        failed(
            "time_selection",
            "the requested instant has no retained lower TimeEvidence bracket",
        )
    })?;
    let resolved_seq = match upper {
        Some((tick, _)) => tick
            .recorded_at
            .checked_sub(1)
            .ok_or_else(|| failed("time_selection", "upper TimeEvidence sequence underflow"))?,
        None => selection.frontier,
    };
    if lower != selection.lower
        || lower_entry != selection.lower_entry
        || upper.map(|(tick, _)| tick) != selection.upper
        || upper.map(|(_, identity)| identity) != selection.upper_entry
        || resolved_seq != selection.resolved_seq
        || resolved_seq != known_at
    {
        return Err(failed(
            "time_selection",
            "the complete authenticated tick history does not reproduce the retained brackets and known-at sequence",
        ));
    }
    Ok(())
}
