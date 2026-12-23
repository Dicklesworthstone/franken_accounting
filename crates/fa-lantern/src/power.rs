//! Error-seeding detection power measurement (Mills, 1972; bead `fa-r8zg.42`).
//!
//! Takes an in-memory [`Snapshot`] of the user's own book, plants synthetic
//! schemes **one at a time in fresh copies** (so twenty schemes at once never
//! shift the detector's baseline), runs the procedure over each copy, and
//! reports detection counts by size bucket.
//!
//! Constitutional guarantees:
//! - `#![forbid(unsafe_code)]`, zero clock/entropy/network/filesystem.
//! - Deterministic from `(snapshot.inputs_digest, procedure.id(), seed, trial)`.
//! - Never writes to the journal or creates a scenario; works on closed years.
//! - Claim class is always [`Claim::Statistical`], with explicit text stating
//!   that real schemes may differ from planted ones.
//! - Lives beside the procedures in `fa-lantern`; `fa-gen` never ships in `fa`.
//!
//! A planter plants what its procedure looks at: the currency
//! `numbers.threshold_splitting` examines, a clock record for
//! `jet.weekend_holiday`. A book or a parameter that leaves no room for such a
//! scheme is reported as not measured, never as "0 found".

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use fa_journal::KernelError;
use fa_journal::genesis::{BookContext, UnitPolicy};
use fa_model::{
    AccountType, ControlKind, ControlPayload, EntryClass, EntryOrigin, EntryPayload, Erasable,
    Id128, LegPayload, Oid,
};
use fa_money::{Amount, Side, UnitId, UnitKind};
use fa_registry::procedures::Claim;
use fa_time::{DateDay, PeriodKind, Weekday};
use fgdb_crypto::Hasher;
use fgdb_types::{CommitSeq, VId};

use crate::cutoff::PeriodBoundary;
use crate::duplicates::{SameSameDifferent, SameSameSame};
use crate::jet::{RoundAmounts, ThinDescriptions, Weekend, WeekendHoliday};
use crate::numbers::ThresholdSplitting;
use crate::{
    Cancellation, Cite, LanternError, Procedure, ProcedureRun, Snapshot, SnapshotEntry,
    run_over_metered,
};

const POWER_SEED_DOMAIN: &[u8] = b"fa:lantern:power-seed:v1";
pub const POWER_DISCLAIMER: &str =
    "Statistical error-seeding estimate: real schemes may differ from planted synthetic schemes.";

/// The most schemes one measurement plants. Each is a whole run of the
/// procedure over its own copy of the book.
pub const MAX_POWER_TRIALS: u32 = 200;

/// The most entries one planted scheme holds.
const MAX_SCHEME_ENTRIES: u32 = 1_000;

/// The preparer of planted entries: no principal of the book, so procedures
/// read it as a person.
const PLANTED_PREPARER: VId = VId(999_001);

/// The procedures with a planter.
const PLANTERS: &[&str] = &[
    RoundAmounts::ID,
    Weekend::ID,
    WeekendHoliday::ID,
    ThinDescriptions::ID,
    SameSameSame::ID,
    SameSameDifferent::ID,
    ThresholdSplitting::ID,
    PeriodBoundary::ID,
];

/// Whether `procedure_id` has a registered in-memory synthetic scheme planter.
#[must_use]
pub fn has_planter(procedure_id: &str) -> bool {
    PLANTERS.contains(&procedure_id)
}

/// How many schemes to plant, and the seed their amounts are drawn from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerRequest {
    pub trials: u32,
    pub seed: u64,
}

/// Size stratum of a planted entry, by its amount in whole units.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PowerSizeBucket {
    Large,
    Medium,
    Small,
}

impl PowerSizeBucket {
    /// The bucket `mantissa` falls in, `one` being the mantissa of one unit.
    fn of(mantissa: i128, one: i128) -> Result<Self, LanternError> {
        let at_least = |whole: i128| {
            whole
                .checked_mul(one)
                .map(|edge| mantissa >= edge)
                .ok_or(LanternError::Overflow("planted size bucket"))
        };
        Ok(if at_least(5_000)? {
            Self::Large
        } else if at_least(1_000)? {
            Self::Medium
        } else {
            Self::Small
        })
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Large => "5,000 or more",
            Self::Medium => "1,000 to 5,000",
            Self::Small => "below 1,000",
        }
    }

    /// The bucket as it reads after "19 of 20 planted schemes".
    fn phrase(self, unit: &str) -> String {
        match self {
            Self::Large => format!("of 5,000 {unit} or more"),
            Self::Medium => format!("of 1,000 to 5,000 {unit}"),
            Self::Small => format!("below 1,000 {unit}"),
        }
    }
}

/// Exact record of one planted synthetic trial: the same seed over the same
/// snapshot plants the same digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlantedTrialRecord {
    pub trial: u32,
    pub bucket: PowerSizeBucket,
    pub unit_code: String,
    /// The amount of each planted entry.
    pub amount: Amount,
    pub planted_vids: Vec<VId>,
    pub planted_digests: Vec<[u8; 32]>,
    pub detected: bool,
}

/// Aggregated detection count for one size bucket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerBucketSummary {
    pub bucket: PowerSizeBucket,
    pub unit_code: String,
    pub planted: u32,
    pub detected: u32,
}

/// Full replayable result of measuring detection power by error seeding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeededPowerReport {
    pub procedure: String,
    pub version: u16,
    pub claim: Claim,
    pub seed: u64,
    pub measured: bool,
    pub unmeasured_reason: Option<String>,
    pub buckets: Vec<PowerBucketSummary>,
    pub trials: Vec<PlantedTrialRecord>,
    pub disclaimer: String,
}

impl SeededPowerReport {
    fn unmeasured(procedure: &str, version: u16, seed: u64, reason: String) -> Self {
        Self {
            procedure: procedure.into(),
            version,
            claim: Claim::Statistical,
            seed,
            measured: false,
            unmeasured_reason: Some(reason),
            buckets: Vec::new(),
            trials: Vec::new(),
            disclaimer: POWER_DISCLAIMER.into(),
        }
    }

    /// The answer for `run`'s procedure when it has no planter.
    #[must_use]
    pub fn without_planter(run: &ProcedureRun, seed: u64) -> Self {
        Self::unmeasured(&run.procedure, run.version, seed, no_planter())
    }

    #[must_use]
    pub fn total_planted(&self) -> u32 {
        self.buckets.iter().map(|b| b.planted).sum()
    }

    #[must_use]
    pub fn total_detected(&self) -> u32 {
        self.buckets.iter().map(|b| b.detected).sum()
    }

    #[must_use]
    pub fn human_summary(&self) -> String {
        if let Some(reason) = &self.unmeasured_reason {
            return format!(
                "Detection power for `{}` is not measured: {reason}.",
                self.procedure
            );
        }
        let parts: Vec<String> = self
            .buckets
            .iter()
            .enumerate()
            .map(|(i, b)| {
                format!(
                    "{} of {}{} {}",
                    b.detected,
                    b.planted,
                    if i == 0 { " planted schemes" } else { "" },
                    b.bucket.phrase(&b.unit_code)
                )
            })
            .collect();
        format!(
            "Detection power (seed {}): found {}. {}",
            self.seed,
            parts.join(", and "),
            self.disclaimer
        )
    }
}

fn no_planter() -> String {
    "no kind of test scheme is defined for this procedure".into()
}

/// Why a trial was not planted: this book or these parameters leave no room
/// for the scheme, or a real failure.
enum PlantError {
    Unmeasured(String),
    Lantern(LanternError),
}

impl From<LanternError> for PlantError {
    fn from(error: LanternError) -> Self {
        Self::Lantern(error)
    }
}

fn unmeasured(reason: impl Into<String>) -> PlantError {
    PlantError::Unmeasured(reason.into())
}

fn trial_hash(inputs_digest: &[u8; 32], procedure_id: &str, seed: u64, trial: u32) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(POWER_SEED_DOMAIN);
    h.update(inputs_digest);
    h.update(procedure_id.as_bytes());
    h.update(&seed.to_le_bytes());
    h.update(&trial.to_le_bytes());
    h.finalize().0
}

/// The unit to plant in: the one most of the book's legs use, among those of
/// currency `iso4217` when the procedure examines one.
fn planting_unit(snapshot: &Snapshot, book: &BookContext, iso4217: Option<u16>) -> Option<UnitId> {
    let wanted = |unit: UnitId| {
        book.units.get(unit).is_some_and(|row| match iso4217 {
            Some(code) => matches!(row.kind, UnitKind::Currency { iso4217 } if iso4217 == code),
            None => true,
        })
    };
    let mut legs: BTreeMap<UnitId, u64> = BTreeMap::new();
    for leg in snapshot.entries.iter().flat_map(|e| &e.entry.proposal.legs) {
        if wanted(leg.amount.unit) {
            *legs.entry(leg.amount.unit).or_default() += 1;
        }
    }
    legs.into_iter()
        .max_by_key(|(unit, count)| (*count, Reverse(*unit)))
        .map(|(unit, _)| unit)
        .or_else(|| match iso4217 {
            Some(_) => book.units.iter().map(|(id, _)| id).find(|id| wanted(*id)),
            None => book.units.lookup("USD"),
        })
}

/// Where a book's schemes are planted: two of its accounts, in its earliest
/// normal period.
struct Site {
    debit: VId,
    credit: VId,
    unit: UnitId,
    unit_code: String,
    /// The mantissa of one whole unit.
    one: i128,
    day: DateDay,
    period: String,
    /// The first of a run of entry ids and sequences the snapshot does not use.
    first_vid: u128,
    first_seq: u64,
}

impl Site {
    fn find(
        snapshot: &Snapshot,
        book: &BookContext,
        procedure: &dyn Procedure,
    ) -> Result<Self, PlantError> {
        let iso4217 = if procedure.id() == ThresholdSplitting::ID {
            let code = procedure.params().get_u32("currency_iso4217")?;
            Some(u16::try_from(code).map_err(|_| unmeasured("no unit has that currency code"))?)
        } else {
            None
        };
        let (unit, row) = planting_unit(snapshot, book, iso4217)
            .and_then(|unit| Some((unit, book.units.get(unit)?)))
            .ok_or_else(|| unmeasured("the book has no unit to plant a scheme in"))?;
        let takes = |policy: UnitPolicy| match policy {
            UnitPolicy::Single(only) => only == unit,
            UnitPolicy::AnyCurrency => matches!(row.kind, UnitKind::Currency { .. }),
            UnitPolicy::AnyUnit => true,
        };
        let leaves: Vec<(VId, AccountType)> = snapshot
            .accounts
            .iter()
            .filter(|(_, account)| account.is_leaf && takes(account.unit_policy))
            .map(|(vid, account)| (*vid, AccountType(account.account_type)))
            .collect();
        let debit = leaves
            .iter()
            .find(|(_, kind)| matches!(*kind, AccountType::EXPENSE | AccountType::ASSET))
            .or_else(|| leaves.first())
            .map(|(vid, _)| *vid);
        let credit = leaves
            .iter()
            .map(|(vid, _)| *vid)
            .find(|vid| Some(*vid) != debit);
        let (Some(debit), Some(credit)) = (debit, credit) else {
            return Err(unmeasured(format!(
                "the book has no two leaf accounts that take {} to post a scheme between",
                row.code
            )));
        };
        let (day, period) = snapshot
            .periods
            .values()
            .filter(|period| period.kind == PeriodKind::Normal)
            .min_by_key(|period| period.start)
            .map(|period| (period.start, period.code.clone()))
            .or_else(|| {
                let first = snapshot.entries.iter().find(|e| e.posts())?;
                Some((first.entry.proposal.effective_date, first.period.clone()))
            })
            .ok_or_else(|| unmeasured("the book has no period to plant a scheme in"))?;
        // Findings cite the lowest entry ids first and at most `MAX_CITES` of
        // them, so planted ids go below the book's own where there is room.
        let ids = || snapshot.entries.iter().map(|e| e.vid.0);
        let room = u128::from(MAX_SCHEME_ENTRIES);
        let first_vid = if ids().min().is_none_or(|lowest| lowest > room) {
            1
        } else {
            ids()
                .max()
                .and_then(|highest| highest.checked_add(1))
                .ok_or(LanternError::Overflow("planted entry id"))?
        };
        Ok(Self {
            debit,
            credit,
            unit,
            unit_code: row.code.clone(),
            one: row.one(),
            day,
            period,
            first_vid,
            first_seq: snapshot.coordinate.known_at.0.saturating_add(1),
        })
    }

    /// The mantissa of `whole` units.
    fn amount(&self, whole: i128) -> Result<i128, LanternError> {
        whole
            .checked_mul(self.one)
            .ok_or(LanternError::Overflow("planted amount"))
    }
}

/// What a planted entry records.
enum Content {
    /// A two-leg posting of this mantissa.
    Posting(i128),
    /// What the clock read, in nanoseconds since 1970 UTC.
    Clock(u64),
}

/// The entries one trial adds to its copy of the book.
struct Scheme<'a> {
    book: &'a BookContext,
    site: &'a Site,
    digest: [u8; 32],
    key: String,
    entries: Vec<SnapshotEntry>,
}

impl Scheme<'_> {
    fn add(
        &mut self,
        content: Content,
        effective_date: DateDay,
        document_date: Option<DateDay>,
        description: &str,
    ) -> Result<(), LanternError> {
        let n = self.entries.len() as u64;
        let mut salt = Hasher::new();
        salt.update(&self.digest);
        salt.update(&n.to_le_bytes());
        let salt = salt.finalize().0;
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&salt[..24]);
        let refused = |what: &str, error: String| LanternError::Parameter {
            procedure: "power".into(),
            name: what.into(),
            message: format!("the planted entry is not a valid entry: {error}"),
        };
        let (class, period, legs, control, origin) = match content {
            Content::Posting(mantissa) => {
                let amount = Amount::new(self.site.unit, mantissa);
                (
                    EntryClass::ORIGINAL,
                    self.site.period.clone(),
                    vec![
                        LegPayload::simple(Side::Debit, self.site.debit, amount),
                        LegPayload::simple(Side::Credit, self.site.credit, amount),
                    ],
                    None,
                    EntryOrigin::Intent {
                        intent_oid: Oid(salt),
                        intent_kind: 1,
                    },
                )
            }
            Content::Clock(observed_utc_ns) => (
                EntryClass::TIME_CONTROL,
                String::new(),
                Vec::new(),
                Some(ControlPayload::TimeTick {
                    observed_utc_ns,
                    source: 0,
                    monotonic_ok: true,
                }),
                EntryOrigin::Control {
                    control_kind: ControlKind::TIME_TICK,
                    spec_body_digest: salt,
                },
            ),
        };
        let unit_totals = if legs.is_empty() {
            Vec::new()
        } else {
            EntryPayload::fold_unit_totals(&legs).map_err(|e| refused("legs", e.to_string()))?
        };
        let entry = EntryPayload {
            schema_minor: 0,
            book_id: self.book.book_id,
            branch_id: Id128::TRUNK,
            class,
            effective_date,
            document_date,
            description: Erasable::seal(
                &description.to_string(),
                None,
                &self.book.seal_key,
                salt,
                nonce,
            ),
            effective_period: None,
            unit_totals,
            legs,
            control,
            base_totals: None,
            idempotency_key: format!("{}-{n}", self.key).into_bytes(),
            origin,
            principal_ref: PLANTED_PREPARER,
            session_ref: None,
            evidence: Vec::new(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        }
        .seal(Vec::new(), None)
        .map_err(|e| refused("entry", e.to_string()))?;
        let vid = self
            .site
            .first_vid
            .checked_add(u128::from(n))
            .ok_or(LanternError::Overflow("planted entry id"))?;
        self.entries.push(SnapshotEntry {
            vid: VId(vid),
            entry,
            recorded_at: CommitSeq(self.site.first_seq.saturating_add(n)),
            period,
            approvals: Vec::new(),
        });
        Ok(())
    }

    /// Record that the clock read noon UTC on `day`.
    fn clock(&mut self, day: DateDay) -> Result<(), PlantError> {
        let observed_utc_ns = u64::try_from(day.0)
            .ok()
            .and_then(|days| days.checked_mul(86_400))
            .and_then(|seconds| seconds.checked_add(43_200))
            .and_then(|seconds| seconds.checked_mul(1_000_000_000))
            .ok_or_else(|| unmeasured("the book's first period is outside the clock's range"))?;
        self.add(
            Content::Clock(observed_utc_ns),
            day,
            None,
            "Synthetic error-seeding clock record",
        )?;
        Ok(())
    }
}

/// One trial's copy of the book, and what was planted in it.
struct Planted {
    snapshot: Snapshot,
    mantissa: i128,
    postings: Vec<(VId, [u8; 32])>,
}

fn plant_trial(
    snapshot: &Snapshot,
    book: &BookContext,
    procedure: &dyn Procedure,
    site: &Site,
    seed: u64,
    trial: u32,
) -> Result<Planted, PlantError> {
    let digest = trial_hash(&snapshot.inputs_digest, procedure.id(), seed, trial);
    let mut head = [0u8; 8];
    head.copy_from_slice(&digest[..8]);
    let draw = u64::from_le_bytes(head);
    // Trials alternate between a large scheme and a small one.
    let large = trial.is_multiple_of(2);
    let ordinary = site.amount(i128::from(if large {
        5_000 + draw % 5_000
    } else {
        100 + draw % 800
    }))?;
    let mut scheme = Scheme {
        book,
        site,
        digest,
        key: format!("power-{}-{seed}-{trial}", procedure.id()),
        entries: Vec::new(),
    };
    let params = procedure.params();
    let mantissa = match procedure.id() {
        RoundAmounts::ID => {
            // Small ones are whole hundreds: round only at round_power <= 2.
            let whole = if large {
                10i128
                    .checked_pow(params.get_u32("round_power")?)
                    .and_then(|step| step.max(1_000).checked_mul(i128::from(5 + draw % 10)))
                    .ok_or(LanternError::Overflow("planted round amount"))?
            } else {
                i128::from(100 + draw % 8 * 100)
            };
            let mantissa = site.amount(whole)?;
            scheme.add(
                Content::Posting(mantissa),
                site.day,
                None,
                "Synthetic error-seeding round entry",
            )?;
            mantissa
        }
        id @ (Weekend::ID | WeekendHoliday::ID) => {
            let saturday = site
                .day
                .add_days(6)
                .and_then(|end| end.try_last_weekday_on_or_before(Weekday::Saturday))
                .map_err(|e| LanternError::from(KernelError::from(e)))?;
            // jet.weekend_holiday dates an entry by the last clock record
            // before it, so the scheme brings its own.
            if id == WeekendHoliday::ID {
                if params.get("principal_kind")? > 1 {
                    return Err(unmeasured(
                        "schemes are planted as a person's work, and principal_kind selects another kind of preparer",
                    ));
                }
                scheme.clock(saturday)?;
            }
            scheme.add(
                Content::Posting(ordinary),
                saturday,
                Some(saturday),
                "Synthetic error-seeding weekend entry",
            )?;
            ordinary
        }
        ThinDescriptions::ID => {
            scheme.add(Content::Posting(ordinary), site.day, None, "x")?;
            ordinary
        }
        id @ (SameSameSame::ID | SameSameDifferent::ID) => {
            let second = if id == SameSameDifferent::ID {
                site.day
                    .succ()
                    .map_err(|e| LanternError::from(KernelError::from(e)))?
            } else {
                site.day
            };
            for day in [site.day, second] {
                scheme.add(
                    Content::Posting(ordinary),
                    day,
                    None,
                    "Synthetic error-seeding duplicate pair",
                )?;
            }
            ordinary
        }
        ThresholdSplitting::ID => {
            let count = params.get_u32("min_count")?.max(2);
            if count > MAX_SCHEME_ENTRIES {
                return Err(unmeasured(format!(
                    "min_count {count} asks for more than {MAX_SCHEME_ENTRIES} entries in one scheme"
                )));
            }
            // Large: each payment one unit under the threshold.
            let mantissa = if large {
                params
                    .get("threshold")?
                    .checked_sub(site.one)
                    .ok_or(LanternError::Overflow("planted split payment"))?
                    .max(params.get("floor")?)
            } else {
                site.amount(250)?
            };
            for _ in 0..count {
                scheme.add(
                    Content::Posting(mantissa),
                    site.day,
                    None,
                    "Synthetic error-seeding split payment",
                )?;
            }
            mantissa
        }
        PeriodBoundary::ID => {
            let elsewhere = [-35, 35]
                .into_iter()
                .filter_map(|days| site.day.add_days(days).ok())
                .find(|day| {
                    snapshot
                        .document_period_code_of(book, *day, None)
                        .is_ok_and(|code| code != site.period)
                })
                .ok_or_else(|| {
                    unmeasured("the book's calendar has no second period to date a document in")
                })?;
            scheme.add(
                Content::Posting(ordinary),
                site.day,
                Some(elsewhere),
                "Synthetic error-seeding cutoff boundary entry",
            )?;
            ordinary
        }
        _ => return Err(unmeasured(no_planter())),
    };
    let postings: Vec<&SnapshotEntry> = scheme.entries.iter().filter(|e| e.posts()).collect();
    if let Some(through) = snapshot.coordinate.effective_through
        && postings
            .iter()
            .any(|e| e.entry.proposal.effective_date > through)
    {
        return Err(unmeasured(format!(
            "the cutoff {} leaves no day to plant a scheme on",
            through.render()
        )));
    }
    let postings = postings
        .into_iter()
        .map(|e| (e.vid, e.entry.entry_digest))
        .collect();
    let mut copy = snapshot.clone();
    copy.entries.append(&mut scheme.entries);
    copy.entries.sort_by_key(|e| e.vid);
    Ok(Planted {
        snapshot: copy,
        mantissa,
        postings,
    })
}

/// Measure detection power of `procedure` over `snapshot` by planting
/// `request.trials` synthetic schemes one at a time in fresh copies of
/// `snapshot`. `budget` bounds each planted run by itself.
pub fn measure_seeded_power(
    snapshot: &Snapshot,
    book: &BookContext,
    procedure: &dyn Procedure,
    request: PowerRequest,
    budget: Option<u64>,
    cancellation: Option<&dyn Cancellation>,
) -> Result<SeededPowerReport, LanternError> {
    let PowerRequest { trials, seed } = request;
    if !(1..=MAX_POWER_TRIALS).contains(&trials) {
        return Err(LanternError::Parameter {
            procedure: procedure.id().into(),
            name: "power".into(),
            message: format!("plants 1 to {MAX_POWER_TRIALS} schemes, not {trials}"),
        });
    }
    let not_measured = |reason: String| {
        SeededPowerReport::unmeasured(procedure.id(), procedure.version(), seed, reason)
    };
    if !has_planter(procedure.id()) {
        return Ok(not_measured(no_planter()));
    }
    let site = match Site::find(snapshot, book, procedure) {
        Ok(site) => site,
        Err(PlantError::Unmeasured(reason)) => return Ok(not_measured(reason)),
        Err(PlantError::Lantern(error)) => return Err(error),
    };

    let mut records = Vec::with_capacity(trials as usize);
    let mut counts: BTreeMap<PowerSizeBucket, (u32, u32)> = BTreeMap::new();
    for trial in 0..trials {
        let planted = match plant_trial(snapshot, book, procedure, &site, seed, trial) {
            Ok(planted) => planted,
            Err(PlantError::Unmeasured(reason)) => return Ok(not_measured(reason)),
            Err(PlantError::Lantern(error)) => return Err(error),
        };
        let run = run_over_metered(&planted.snapshot, book, procedure, budget, cancellation)?;
        let vids: BTreeSet<VId> = planted.postings.iter().map(|(vid, _)| *vid).collect();
        let detected = run.findings.iter().flat_map(|f| &f.cites).any(|c| match c {
            Cite::Entry(vid) | Cite::Leg { entry: vid, .. } => vids.contains(vid),
            _ => false,
        });
        let bucket = PowerSizeBucket::of(planted.mantissa, site.one)?;
        let (seeded, found) = counts.entry(bucket).or_default();
        *seeded += 1;
        *found += u32::from(detected);
        let (planted_vids, planted_digests) = planted.postings.into_iter().unzip();
        records.push(PlantedTrialRecord {
            trial,
            bucket,
            unit_code: site.unit_code.clone(),
            amount: Amount::new(site.unit, planted.mantissa),
            planted_vids,
            planted_digests,
            detected,
        });
    }

    Ok(SeededPowerReport {
        procedure: procedure.id().into(),
        version: procedure.version(),
        claim: Claim::Statistical,
        seed,
        measured: true,
        unmeasured_reason: None,
        buckets: counts
            .into_iter()
            .map(|(bucket, (planted, detected))| PowerBucketSummary {
                bucket,
                unit_code: site.unit_code.clone(),
                planted,
                detected,
            })
            .collect(),
        trials: records,
        disclaimer: POWER_DISCLAIMER.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Params;
    use crate::catalog::{Inputs, build};

    const TEN: PowerRequest = PowerRequest {
        trials: 10,
        seed: 42,
    };

    struct DisabledRoundAmounts {
        params: Params,
    }

    impl Procedure for DisabledRoundAmounts {
        fn id(&self) -> &'static str {
            RoundAmounts::ID
        }
        fn version(&self) -> u16 {
            2
        }
        fn params(&self) -> &Params {
            &self.params
        }
        fn run(
            &self,
            _snapshot: &Snapshot,
            _book: &BookContext,
            _work: &mut crate::Meter<'_>,
        ) -> Result<Vec<crate::Finding>, LanternError> {
            Ok(Vec::new())
        }
    }

    fn found(report: &SeededPowerReport, bucket: PowerSizeBucket) -> (u32, u32) {
        report
            .buckets
            .iter()
            .find(|b| b.bucket == bucket)
            .map_or((0, 0), |b| (b.detected, b.planted))
    }

    #[test]
    fn seeded_power_is_deterministic_measures_by_size_and_reports_zero_when_switched_off() {
        let (snapshot, book) = crate::tests::one_posting_snapshot_and_book_for_power();
        let before_entries = snapshot.entries.len();
        let proc = RoundAmounts::new().unwrap();

        let run1 = measure_seeded_power(&snapshot, &book, &proc, TEN, None, None).unwrap();
        let run2 = measure_seeded_power(&snapshot, &book, &proc, TEN, None, None).unwrap();
        assert_eq!(
            run1, run2,
            "same seed must yield bit-for-bit identical power report"
        );
        assert_eq!(
            snapshot.entries.len(),
            before_entries,
            "original snapshot must never change"
        );
        assert!(run1.measured);
        assert_eq!(run1.claim, Claim::Statistical);
        assert!(run1.disclaimer.contains("real schemes may differ"));

        // Large schemes are multiples of 1,000 and all found; small ones are
        // whole hundreds, which the default round_power = 3 does not call round.
        assert_eq!(found(&run1, PowerSizeBucket::Large), (5, 5));
        assert_eq!(found(&run1, PowerSizeBucket::Small), (0, 5));
        assert_eq!(
            run1.human_summary(),
            format!(
                "Detection power (seed 42): found 5 of 5 planted schemes of 5,000 USD or more, and 0 of 5 below 1,000 USD. {POWER_DISCLAIMER}"
            )
        );

        // Planted negative: a detector switched off reports 0 found across all trials!
        let off = DisabledRoundAmounts {
            params: Params::defaults(RoundAmounts::ID).unwrap(),
        };
        let off_report = measure_seeded_power(&snapshot, &book, &off, TEN, None, None).unwrap();
        assert_eq!(off_report.total_planted(), 10);
        assert_eq!(off_report.total_detected(), 0);

        for trials in [0, MAX_POWER_TRIALS + 1] {
            let request = PowerRequest { trials, seed: 42 };
            assert!(matches!(
                measure_seeded_power(&snapshot, &book, &proc, request, None, None),
                Err(LanternError::Parameter { name, .. }) if name == "power"
            ));
        }
    }

    /// A planter that misses what its procedure looks at would report "0
    /// found" and blame the procedure. The clock record is a Wednesday's: a
    /// weekend scheme that only sets its own dates goes unseen behind it.
    #[test]
    fn every_planter_plants_what_its_procedure_finds() {
        let (mut snapshot, book) = crate::tests::one_posting_snapshot_and_book_for_power();
        let procedure = build(
            Weekend::ID,
            Params::defaults(Weekend::ID).unwrap(),
            Inputs::default(),
        )
        .unwrap();
        let site = match Site::find(&snapshot, &book, procedure.as_ref()) {
            Ok(site) => site,
            Err(_) => panic!("the book has two accounts and a period"),
        };
        let mut clock = Scheme {
            book: &book,
            site: &site,
            digest: [7; 32],
            key: "wednesday".into(),
            entries: Vec::new(),
        };
        let wednesday = DateDay::from_ymd(2026, 1, 14).unwrap();
        assert!(clock.clock(wednesday).is_ok());
        snapshot.entries.append(&mut clock.entries);
        snapshot.coordinate.known_at = CommitSeq(3);

        for id in PLANTERS {
            let procedure = build(id, Params::defaults(id).unwrap(), Inputs::default()).unwrap();
            let report =
                measure_seeded_power(&snapshot, &book, procedure.as_ref(), TEN, None, None)
                    .unwrap();
            assert!(report.measured, "{id}: {}", report.human_summary());
            assert_eq!(report.total_planted(), 10, "{id}");
            assert_eq!(found(&report, PowerSizeBucket::Large), (5, 5), "{id}");
        }
        assert!(!has_planter("graph.ponzi_motif"));
    }

    /// The procedure examines one currency, so the scheme is planted in it; a
    /// book with no account for that currency is not measured, and a scheme is
    /// filed under the size it has, not the size aimed at.
    #[test]
    fn a_split_payment_is_planted_in_the_currency_examined_and_filed_by_its_amount() {
        let (mut snapshot, book) = crate::tests::one_posting_snapshot_and_book_for_power();
        let measure = |snapshot: &Snapshot, settings: &[(&str, i128)]| {
            let mut params = Params::defaults(ThresholdSplitting::ID).unwrap();
            for (name, value) in settings {
                params = params.set(name, *value).unwrap();
            }
            let procedure = build(ThresholdSplitting::ID, params, Inputs::default()).unwrap();
            measure_seeded_power(snapshot, &book, procedure.as_ref(), TEN, None, None).unwrap()
        };
        let euro = [("currency_iso4217", 978)];
        let report = measure(&snapshot, &euro);
        assert!(!report.measured);
        assert!(
            report.human_summary().contains("take EUR"),
            "{}",
            report.human_summary()
        );

        let eur = book.units.lookup("EUR").unwrap();
        let cash = snapshot.accounts.values().next().unwrap().clone();
        for (n, code) in [(1, "1010"), (2, "1020")] {
            let mut account = cash.clone();
            account.vid = VId(n);
            account.code = code.into();
            account.unit_policy = UnitPolicy::Single(eur);
            snapshot.accounts.insert(account.vid, account);
        }
        let report = measure(&snapshot, &euro);
        assert_eq!(found(&report, PowerSizeBucket::Large), (5, 5));
        assert!(report.trials.iter().all(|t| t.unit_code == "EUR"));

        // One unit under a threshold of 1,000.00 is 999.00: no large scheme.
        let report = measure(&snapshot, &[("threshold", 100_000), ("floor", 50_000)]);
        assert_eq!(found(&report, PowerSizeBucket::Large), (0, 0));
        assert_eq!(found(&report, PowerSizeBucket::Small), (5, 10));
    }
}
