//! Journal-entry testing (plan §11.2; AS 2401 ¶61, ISA 240 ¶A41): the
//! characteristics auditors test every population of entries for, each as a
//! registered procedure with pinned parameters. Every hit cites the entry
//! (and the legs or approval that made it a hit) and reports the population
//! it was drawn from.

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::KernelError;
use fa_journal::attestation::{AttestationClaim, Subject};
use fa_journal::genesis::{BookContext, TimeZonePolicy};
use fa_model::limits::{MAX_DESCRIPTION_BYTES, MAX_EXTERNAL_ID_BYTES};
use fa_model::{ControlPayload, EntryOrigin, Oid};
use fa_policy::PrincipalKind;
use fa_registry::evidence_policy::EvidencePolicy;
use fa_registry::holidays::{HolidayCalendarRow, HolidayCalendars};
use fa_time::{PeriodState, Weekday};
use fgdb_types::{CommitSeq, VId};

use crate::amount::{amount_magnitude, amount_share_bps, signed_leg};
use crate::{
    Cite, Finding, LanternError, MAX_CITES, Meter, Params, Procedure, Severity, Snapshot, Statistic,
};

pub(crate) fn finding(
    procedure: &str,
    severity: Severity,
    statistic: Statistic,
    cites: Vec<Cite>,
    narrative: String,
) -> Finding {
    Finding {
        procedure: procedure.to_string(),
        version: crate::bind(procedure).map_or(1, |row| row.version),
        severity,
        statistic,
        cites,
        narrative,
    }
}

pub(crate) fn ordinal(i: usize) -> Result<u16, LanternError> {
    u16::try_from(i).map_err(|_| LanternError::Overflow("leg ordinal"))
}

macro_rules! procedure_boilerplate {
    ($ty:ident, $id:literal, $version:literal) => {
        impl $ty {
            pub const ID: &'static str = $id;

            /// The current registered algorithm and pinned defaults.
            pub fn new() -> Result<Self, LanternError> {
                Ok(Self::with(Params::defaults($id)?))
            }

            /// The current registered algorithm with explicit parameters.
            #[must_use]
            pub fn with(params: Params) -> Self {
                Self::with_version(params, $version)
            }

            /// Only the version-aware catalog constructs historical algorithms.
            pub(crate) fn with_version(params: Params, version: u16) -> Self {
                Self { params, version }
            }
        }
    };
    ($ty:ident, $id:literal) => {
        impl $ty {
            pub const ID: &'static str = $id;

            /// With the registry's pinned defaults.
            pub fn new() -> Result<Self, LanternError> {
                Ok(Self {
                    params: Params::defaults($id)?,
                })
            }

            /// With explicit (registered) parameters.
            #[must_use]
            pub fn with(params: Params) -> Self {
                Self { params }
            }
        }
    };
}
pub(crate) use procedure_boilerplate;

/// `jet.round_amounts`: legs whose magnitude is a whole multiple of
/// `10^round_power` units. Version 2 selects the effective window before
/// supersession netting; version 1 retains its original all-date population.
pub struct RoundAmounts {
    params: Params,
    version: u16,
}
procedure_boilerplate!(RoundAmounts, "jet.round_amounts", 2);

impl Procedure for RoundAmounts {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        self.version
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let power = self.params.get_u32("round_power")?;
        if power > 30 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "round_power".into(),
                message: "must be at most 30".into(),
            });
        }
        let factor = 10i128
            .checked_pow(power)
            .ok_or(LanternError::Overflow("round factor"))?;
        let mut population = 0u64;
        let mut hits = Vec::new();
        let through = if self.version == 1 {
            None
        } else {
            snapshot.coordinate.effective_through
        };
        for e in snapshot.live_postings_through(through)? {
            work.entry()?;
            let mut round = Vec::new();
            for (i, leg) in e.entry.proposal.legs.iter().enumerate() {
                work.leg()?;
                population += 1;
                let Some(unit) = book.units.get(leg.amount.unit) else {
                    return Err(
                        KernelError::Corrupt("a leg names an unregistered unit".into()).into(),
                    );
                };
                let base = unit
                    .one()
                    .checked_mul(factor)
                    .ok_or(LanternError::Overflow("round base"))?;
                let m = leg.amount.mantissa;
                if m != 0 && m.checked_rem(base) == Some(0) {
                    round.push(ordinal(i)?);
                }
            }
            if !round.is_empty() {
                hits.push((e.vid, round, e.entry.proposal.legs.len()));
            }
        }
        Ok(hits
            .into_iter()
            .map(|(vid, round, legs)| {
                let mut cites = vec![Cite::Entry(vid)];
                cites.extend(round.iter().take(MAX_CITES - 1).map(|o| Cite::Leg {
                    entry: vid,
                    ordinal: *o,
                }));
                let severity = if round.len() == legs {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                let cited = if round.len() > MAX_CITES - 1 {
                    format!(" (the first {} legs cited)", MAX_CITES - 1)
                } else {
                    String::new()
                };
                let mut value = finding(
                    Self::ID,
                    severity,
                    Statistic::count("round_legs", round.len() as u64, population),
                    cites,
                    format!(
                        "{} of {legs} legs are whole multiples of 10^{power} units{cited}",
                        round.len()
                    ),
                );
                value.version = self.version;
                value
            })
            .collect())
    }
}

/// `jet.period_end_timing`: entries effective in the last `window_days`
/// days of their period. Version 2 selects the effective window before
/// supersession netting; version 1 retains its original all-date population.
pub struct PeriodEndTiming {
    params: Params,
    version: u16,
}
procedure_boilerplate!(PeriodEndTiming, "jet.period_end_timing", 2);

impl Procedure for PeriodEndTiming {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        self.version
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        _book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let window = i64::from(self.params.get_u32("window_days")?);
        let mut population = 0u64;
        let mut hits = Vec::new();
        let through = if self.version == 1 {
            None
        } else {
            snapshot.coordinate.effective_through
        };
        for e in snapshot.live_postings_through(through)? {
            work.entry()?;
            let Some(period) = snapshot.period_of(e) else {
                continue;
            };
            population += 1;
            // A period's `end` is exclusive (fa-time PeriodDef), so its last
            // day is `end - 1`: an entry on the last day is 0 days from it.
            let days_to_end =
                i64::from(period.end.0) - 1 - i64::from(e.entry.proposal.effective_date.0);
            if (0..window).contains(&days_to_end) {
                hits.push((e.vid, e.period.clone(), days_to_end));
            }
        }
        Ok(hits
            .into_iter()
            .map(|(vid, period, days)| {
                let mut value = finding(
                    Self::ID,
                    Severity::Low,
                    Statistic::count("days_to_period_end", days as u64, population),
                    vec![Cite::Entry(vid), Cite::Period(period)],
                    format!(
                        "effective {days} day(s) before the period's last day (window {window})"
                    ),
                );
                value.version = self.version;
                value
            })
            .collect())
    }
}

/// `jet.post_closing`: entries recorded after their period's first
/// SoftClose, Close or Lock transition.
pub struct PostClosing {
    params: Params,
}
procedure_boilerplate!(PostClosing, "jet.post_closing");

impl Procedure for PostClosing {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        1
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        _book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let mut first_close = BTreeMap::new();
        for (period, transitions) in &snapshot.transitions {
            for t in transitions {
                work.compare(1)?;
                if matches!(
                    t.to,
                    PeriodState::SoftClosed | PeriodState::Closed | PeriodState::Locked
                ) {
                    first_close.insert(period.as_str(), *t);
                    break;
                }
            }
        }
        let mut population = 0u64;
        let mut hits = Vec::new();
        for e in snapshot.live_postings()? {
            work.entry()?;
            population += 1;
            if let Some(t) = first_close.get(e.period.as_str())
                && e.recorded_at > t.recorded_at
            {
                hits.push((
                    e.vid,
                    e.period.clone(),
                    e.recorded_at.0 - t.recorded_at.0,
                    t.to,
                ));
            }
        }
        Ok(hits
            .into_iter()
            .map(|(vid, period, after, state)| {
                finding(
                    Self::ID,
                    Severity::Medium,
                    Statistic::count("commits_after_close", after, population),
                    vec![Cite::Entry(vid), Cite::Period(period)],
                    format!(
                        "recorded {after} commit(s) after the period's first transition to {}",
                        state.name()
                    ),
                )
            })
            .collect())
    }
}

/// `jet.weekend`: entries dated on a Saturday or Sunday (document date when
/// present, else effective date).
pub struct Weekend {
    params: Params,
}
procedure_boilerplate!(Weekend, "jet.weekend");

impl Procedure for Weekend {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        1
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        _book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let mut population = 0u64;
        let mut hits = Vec::new();
        for e in snapshot.live_postings()? {
            work.entry()?;
            population += 1;
            let date = e
                .entry
                .proposal
                .document_date
                .unwrap_or(e.entry.proposal.effective_date);
            let weekday = date.weekday();
            if matches!(weekday, Weekday::Saturday | Weekday::Sunday) {
                hits.push((e.vid, weekday.iso()));
            }
        }
        Ok(hits
            .into_iter()
            .map(|(vid, iso)| {
                finding(
                    Self::ID,
                    Severity::Low,
                    Statistic::count("iso_weekday", u64::from(iso), population),
                    vec![Cite::Entry(vid)],
                    format!("dated on ISO weekday {iso} (6 = Saturday, 7 = Sunday)"),
                )
            })
            .collect())
    }
}

/// `jet.weekend_holiday` (plan §11.2, `fa-m35p`): entries recorded on a
/// non-business day of a registered holiday calendar (`registries/holidays.toml`)
/// using journaled `TimeEvidence` ticks mapped through the book's
/// `time_zone_policy` (falling back explicitly to document/effective date only
/// when no prior `TimeTick` exists), filtered by `Principal.kind` (`Human` by
/// default — agents post around the clock).
pub struct WeekendHoliday {
    params: Params,
}
procedure_boilerplate!(WeekendHoliday, "jet.weekend_holiday");

impl WeekendHoliday {
    fn principal_kind_filter(raw: i128) -> Result<Option<PrincipalKind>, LanternError> {
        match raw {
            0 => Ok(None),
            1 => Ok(Some(PrincipalKind::Human)),
            2 => Ok(Some(PrincipalKind::Service)),
            3 => Ok(Some(PrincipalKind::Agent)),
            other => Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "principal_kind".into(),
                message: format!(
                    "expected 0 (all), 1 (Human), 2 (Service), or 3 (Agent); got {other}"
                ),
            }),
        }
    }
}

impl Procedure for WeekendHoliday {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        1
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        _book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let calendar_id = self.params.get_u32("calendar_id")?;
        let filter_kind = Self::principal_kind_filter(self.params.get("principal_kind")?)?;
        let calendars = HolidayCalendars::embedded()?;
        let calendar_row: &HolidayCalendarRow =
            calendars
                .by_id(calendar_id)
                .ok_or_else(|| LanternError::Parameter {
                    procedure: Self::ID.into(),
                    name: "calendar_id".into(),
                    message: format!(
                        "calendar_id {calendar_id} is not registered in registries/holidays.toml"
                    ),
                })?;
        let business_calendar = calendar_row.to_business_calendar()?;

        // Fold journaled PrincipalRecord controls (latest generation per vid)
        // and TimeTick controls from the pinned snapshot in one pass.
        let mut principals: BTreeMap<VId, (u32, PrincipalKind)> = BTreeMap::new();
        let mut ticks: Vec<(CommitSeq, u64)> = Vec::new();
        for e in &snapshot.entries {
            if let Some(rec) = fa_journal::principal::record_of(&e.entry.proposal) {
                work.compare(1)?;
                let entry_slot = principals
                    .entry(rec.principal)
                    .or_insert((rec.generation, rec.kind));
                if rec.generation >= entry_slot.0 {
                    *entry_slot = (rec.generation, rec.kind);
                }
            } else if let Some(ControlPayload::TimeTick {
                observed_utc_ns, ..
            }) = &e.entry.proposal.control
            {
                work.compare(1)?;
                ticks.push((e.recorded_at, *observed_utc_ns));
            }
        }
        ticks.sort_by_key(|(seq, _)| *seq);

        let tz = snapshot.time_zone_policy.unwrap_or(TimeZonePolicy::Utc);
        let mut population = 0u64;
        let mut hits = Vec::new();
        for e in snapshot.live_postings_through(snapshot.coordinate.effective_through)? {
            work.entry()?;
            let preparer_kind = principals
                .get(&e.entry.proposal.principal_ref)
                .map_or(PrincipalKind::Human, |(_, kind)| *kind);
            if let Some(want) = filter_kind
                && preparer_kind != want
            {
                continue;
            }
            population += 1;

            let tick_idx = ticks.partition_point(|(seq, _)| *seq <= e.recorded_at);
            let (date, date_source) = if tick_idx > 0 {
                (tz.civil_date(ticks[tick_idx - 1].1), "recorded_tick")
            } else {
                (
                    e.entry
                        .proposal
                        .document_date
                        .unwrap_or(e.entry.proposal.effective_date),
                    "entry_date",
                )
            };

            if !business_calendar.is_business_day(date) {
                let is_holiday = business_calendar.holidays().binary_search(&date).is_ok();
                hits.push((e.vid, date, is_holiday, date_source, preparer_kind));
            }
        }

        Ok(hits
            .into_iter()
            .map(|(vid, date, is_holiday, date_source, preparer_kind)| {
                let (severity, kind_code, reason) = if is_holiday {
                    (Severity::Medium, 2u64, "declared holiday")
                } else {
                    (Severity::Low, 1u64, "weekend")
                };
                finding(
                    Self::ID,
                    severity,
                    Statistic::count("non_business_day_code", kind_code, population),
                    vec![Cite::Entry(vid)],
                    format!(
                        "{reason} on {} (ISO weekday {}) under calendar `{}` (id {}, source {date_source}, preparer kind {preparer_kind})",
                        date.render(),
                        date.weekday().iso(),
                        calendar_row.code,
                        calendar_row.id,
                    ),
                )
            })
            .collect())
    }
}

/// `jet.self_approved`: entries one of whose recorded approvals was made by
/// the preparing principal, or migrated entries whose legacy
/// `source_approved_by` matches `source_entered_by`.
pub struct SelfApproved {
    params: Params,
}
procedure_boilerplate!(SelfApproved, "jet.self_approved");

impl Procedure for SelfApproved {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        1
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let mut population = 0u64;
        let mut hits: Vec<(VId, Vec<VId>, usize, usize)> = Vec::new();
        for e in snapshot.live_postings()? {
            let legacy_pair = match &e.entry.proposal.origin {
                EntryOrigin::Migration {
                    source_entered_by: Some(entered),
                    source_approved_by: Some(approved),
                    ..
                } => entered
                    .open(&book.seal_key, MAX_EXTERNAL_ID_BYTES)
                    .ok()
                    .zip(approved.open(&book.seal_key, MAX_EXTERNAL_ID_BYTES).ok())
                    .filter(|(ent, app)| !ent.trim().is_empty() && !app.trim().is_empty()),
                _ => None,
            };
            if e.approvals.is_empty() && legacy_pair.is_none() {
                continue;
            }
            work.entry()?;
            population += 1;
            work.compare(e.approvals.len() as u64 + u64::from(legacy_pair.is_some()))?;
            let own: Vec<VId> = e
                .approvals
                .iter()
                .filter(|(_, approver)| *approver == e.entry.proposal.principal_ref)
                .map(|(vid, _)| *vid)
                .collect();
            let legacy_self = usize::from(
                legacy_pair
                    .as_ref()
                    .is_some_and(|(ent, app)| ent.trim() == app.trim()),
            );
            let total_own = own.len() + legacy_self;
            if total_own > 0 {
                let total = e.approvals.len() + usize::from(legacy_pair.is_some());
                hits.push((e.vid, own, total_own, total));
            }
        }
        Ok(hits
            .into_iter()
            .map(|(vid, own, total_own, total)| {
                let mut cites = vec![Cite::Entry(vid)];
                cites.extend(own.iter().map(|a| Cite::Approval(*a)));
                finding(
                    Self::ID,
                    Severity::High,
                    Statistic::count("own_approvals", total_own as u64, population),
                    cites,
                    format!(
                        "{total_own} of {total} recorded approval(s) were made by the preparing principal"
                    ),
                )
            })
            .collect())
    }
}

/// `jet.self_sourced_evidence` (plan §9.3): entries whose only evidence,
/// the documents they cite and every supplement known at the coordinate,
/// carries a self-sourced grade (`AgentUpload`, `Generated`: the grades
/// registries/evidence_policy.toml marks `self_sourced`). A Reviewed
/// attestation by a principal other than the uploader is reported, never
/// exempted: it is what promotion needs, and the documents are still the
/// book's own. An entry citing no document is outside the population.
pub struct SelfSourcedEvidence {
    params: Params,
}
procedure_boilerplate!(SelfSourcedEvidence, "jet.self_sourced_evidence");

impl Procedure for SelfSourcedEvidence {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        1
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        _book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let policy = EvidencePolicy::embedded()?;
        // Who reviewed each document, from the snapshot's attestations.
        let mut reviewers: BTreeMap<Oid, Vec<VId>> = BTreeMap::new();
        for stored in snapshot.attestations.values() {
            work.compare(1)?;
            let a = &stored.attestation;
            if let (AttestationClaim::Reviewed { .. }, Subject::Document(oid)) =
                (&a.claim, &a.subject)
            {
                reviewers.entry(*oid).or_default().push(a.principal);
            }
        }
        let mut population = 0u64;
        let mut hits: Vec<(VId, Vec<Oid>, usize, usize)> = Vec::new();
        for e in snapshot.live_postings()? {
            let mut oids: Vec<Oid> = e
                .entry
                .proposal
                .evidence
                .iter()
                .map(|r| r.document_oid)
                .collect();
            for s in snapshot.supplements.get(&e.vid).into_iter().flatten() {
                oids.extend(s.documents.iter().map(|r| r.document_oid));
            }
            oids.sort_unstable();
            oids.dedup();
            if oids.is_empty() {
                continue;
            }
            work.entry()?;
            population += 1;
            work.compare(oids.len() as u64)?;
            let mut reviewed = 0usize;
            let mut legacy_connectors = 0usize;
            let mut self_sourced = true;
            for oid in &oids {
                let Some(doc) = snapshot.documents.get(oid) else {
                    return Err(KernelError::Corrupt(format!(
                        "entry {:032x} cites a document the book does not hold at the snapshot",
                        e.vid.0
                    ))
                    .into());
                };
                let is_self_sourced = fa_journal::evidence::self_sourced(&policy, doc.grade);
                let is_legacy_connector = fa_journal::evidence::legacy_self_asserted_connector(
                    &policy,
                    doc.grade,
                    doc.connector_signed,
                );
                if !is_self_sourced && !is_legacy_connector {
                    self_sourced = false;
                    break;
                }
                legacy_connectors += usize::from(is_legacy_connector);
                let independent = reviewers
                    .get(oid)
                    .is_some_and(|who| who.iter().any(|p| *p != doc.uploader));
                reviewed += usize::from(independent);
            }
            if self_sourced {
                hits.push((e.vid, oids, reviewed, legacy_connectors));
            }
        }
        Ok(hits
            .into_iter()
            .map(|(vid, oids, reviewed, legacy_connectors)| {
                let n = oids.len();
                let mut cites = vec![Cite::Entry(vid)];
                cites.extend(oids.into_iter().take(MAX_CITES - 1).map(Cite::Document));
                let severity = if reviewed == n {
                    Severity::Medium
                } else {
                    Severity::High
                };
                let detail = if legacy_connectors > 0 {
                    format!(
                        "all {n} document(s) supporting the entry are self-sourced or legacy self-asserted Connector transcript(s) ({legacy_connectors} legacy Connector without an authenticated connector signature, fa-r8zg.16); {reviewed} of them carry a Reviewed attestation by a principal other than their uploader"
                    )
                } else {
                    format!(
                        "all {n} document(s) supporting the entry are self-sourced (AgentUpload or Generated); {reviewed} of them carry a Reviewed attestation by a principal other than their uploader"
                    )
                };
                finding(
                    Self::ID,
                    severity,
                    Statistic::count("self_sourced_documents", n as u64, population),
                    cites,
                    detail,
                )
            })
            .collect())
    }
}

/// `jet.thin_descriptions`: descriptions that open to fewer than `min_chars`
/// characters. An unopenable description is unreadable, never thin.
pub struct ThinDescriptions {
    params: Params,
}
procedure_boilerplate!(ThinDescriptions, "jet.thin_descriptions");

impl Procedure for ThinDescriptions {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        1
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let min = self.params.get_u32("min_chars")? as usize;
        let mut population = 0u64;
        let mut hits = Vec::new();
        let mut unreadable: Vec<VId> = Vec::new();
        for e in snapshot.live_postings()? {
            work.entry()?;
            let Ok(text) = e
                .entry
                .proposal
                .description
                .open(&book.seal_key, MAX_DESCRIPTION_BYTES)
            else {
                unreadable.push(e.vid);
                continue;
            };
            population += 1;
            let chars = text.trim().chars().count();
            if chars < min {
                hits.push((e.vid, chars));
            }
        }
        let mut out: Vec<Finding> = hits
            .into_iter()
            .map(|(vid, chars)| {
                finding(
                    Self::ID,
                    Severity::Low,
                    Statistic::count("description_chars", chars as u64, population),
                    vec![Cite::Entry(vid)],
                    format!("description has {chars} character(s); fewer than {min}"),
                )
            })
            .collect();
        // Unreadable descriptions (erased, or sealed under another key) are
        // counted and reported as such: never thin, never silently skipped.
        if !unreadable.is_empty() {
            let n = unreadable.len() as u64;
            unreadable.sort_unstable();
            unreadable.truncate(MAX_CITES);
            out.push(finding(
                Self::ID,
                Severity::Info,
                Statistic::count("unreadable_descriptions", n, population + n),
                unreadable.into_iter().map(Cite::Entry).collect(),
                format!(
                    "{n} description(s) could not be opened under the book's seal key; counted as unreadable, not thin"
                ),
            ));
        }
        Ok(out)
    }
}

/// `jet.unusual_accounts`: live postings whose undirected debit/credit account
/// pairs are rare in the snapshot population. Version 2 counts each pair once
/// per entry; version 1 incorrectly counted complete account combinations.
pub struct UnusualAccounts {
    params: Params,
}
procedure_boilerplate!(UnusualAccounts, "jet.unusual_accounts");

impl Procedure for UnusualAccounts {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        2
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        _book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let max_pair_count = u64::from(self.params.get_u32("max_pair_count")?);
        let min_population = u64::from(self.params.get_u32("min_population")?);
        let mut live = snapshot.live_postings()?;
        live.sort_by_key(|e| e.vid);
        let population = live.len() as u64;
        if population < min_population {
            return Ok(Vec::new());
        }
        // Retain the two sides, not every entry's Cartesian product. The
        // frequency map holds each distinct pair once across the population.
        let mut entry_accounts = Vec::with_capacity(live.len());
        for e in &live {
            work.entry()?;
            let mut debits = Vec::new();
            let mut credits = Vec::new();
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                if snapshot.accounts.contains_key(&leg.account_ref) {
                    match leg.side {
                        fa_money::Side::Debit => debits.push(leg.account_ref),
                        fa_money::Side::Credit => credits.push(leg.account_ref),
                    }
                }
            }
            debits.sort_unstable();
            debits.dedup();
            credits.sort_unstable();
            credits.dedup();
            entry_accounts.push((e.vid, debits, credits));
        }
        let mut freq: BTreeMap<(VId, VId), (u64, usize)> = BTreeMap::new();
        for (entry_index, (_, debits, credits)) in entry_accounts.iter().enumerate() {
            for &debit in debits {
                for &credit in credits {
                    // Charge before expanding a dense entry or allocating its
                    // next pair. One comparison per entry would hide this work.
                    work.compare(1)?;
                    let pair = (debit.min(credit), debit.max(credit));
                    let (count, last_entry) = freq.entry(pair).or_insert((0, entry_index));
                    // A pair can appear in both directions in the same entry.
                    // Split legs and reciprocal directions still count once.
                    if *count == 0 || *last_entry != entry_index {
                        *count = count
                            .checked_add(1)
                            .ok_or(LanternError::Overflow("account-pair occurrences"))?;
                        *last_entry = entry_index;
                    }
                }
            }
        }
        let mut out = Vec::new();
        for (vid, debits, credits) in entry_accounts {
            work.compare(1)?;
            let mut rarest = None;
            for &debit in &debits {
                for &credit in &credits {
                    work.compare(1)?;
                    let pair = (debit.min(credit), debit.max(credit));
                    // The same retained sides populated every pair above.
                    let candidate = (freq[&pair].0, pair);
                    rarest = Some(rarest.map_or(candidate, |prior| candidate.min(prior)));
                }
            }
            let Some((count, (a, b))) = rarest else {
                continue;
            };
            if count <= max_pair_count {
                let mut cites = vec![Cite::Entry(vid), Cite::Account(a)];
                if a != b {
                    cites.push(Cite::Account(b));
                }
                out.push(finding(
                    Self::ID,
                    Severity::Low,
                    Statistic::count("pair_occurrences", count, population),
                    cites,
                    format!(
                        "debit/credit account pair ({:032x}, {:032x}) occurs {count} time(s) in {population} live postings (max_pair_count {max_pair_count})",
                        a.0, b.0
                    ),
                ));
            }
        }
        Ok(out)
    }
}

/// `jet.unusual_preparers`: postings to an account by a principal who rarely
/// posts to that account.
pub struct UnusualPreparers {
    params: Params,
}
procedure_boilerplate!(UnusualPreparers, "jet.unusual_preparers");

impl Procedure for UnusualPreparers {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        1
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        _book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let max_prep_count = u64::from(self.params.get_u32("max_preparer_count")?);
        let min_acct_entries = u64::from(self.params.get_u32("min_account_entries")?);
        let mut live = snapshot.live_postings()?;
        live.sort_by_key(|e| e.vid);
        let mut acct_totals: BTreeMap<VId, u64> = BTreeMap::new();
        let mut acct_prep_counts: BTreeMap<(VId, VId), u64> = BTreeMap::new();
        let mut acct_preps: BTreeMap<VId, std::collections::BTreeSet<VId>> = BTreeMap::new();
        let mut entry_accts: Vec<(VId, VId, Vec<VId>)> = Vec::with_capacity(live.len());
        for e in &live {
            work.entry()?;
            let prep = e.entry.proposal.principal_ref;
            let mut accts: Vec<VId> = Vec::new();
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                if snapshot.accounts.contains_key(&leg.account_ref) {
                    accts.push(leg.account_ref);
                }
            }
            accts.sort_unstable();
            accts.dedup();
            for &acct in &accts {
                *acct_totals.entry(acct).or_insert(0) += 1;
                *acct_prep_counts.entry((acct, prep)).or_insert(0) += 1;
                acct_preps.entry(acct).or_default().insert(prep);
            }
            entry_accts.push((e.vid, prep, accts));
        }
        let mut out = Vec::new();
        for (vid, prep, accts) in entry_accts {
            work.compare(1)?;
            for acct in accts {
                let total = acct_totals.get(&acct).copied().unwrap_or(0);
                let distinct_preps = acct_preps.get(&acct).map_or(0, |s| s.len());
                let count = acct_prep_counts.get(&(acct, prep)).copied().unwrap_or(0);
                if total >= min_acct_entries && distinct_preps >= 2 && count <= max_prep_count {
                    out.push(finding(
                        Self::ID,
                        Severity::Low,
                        Statistic::count("preparer_account_postings", count, total),
                        vec![Cite::Entry(vid), Cite::Account(acct)],
                        format!(
                            "preparer has {count} of {total} live posting(s) on this account across {distinct_preps} preparers"
                        ),
                    ));
                    break;
                }
            }
        }
        Ok(out)
    }
}

/// `jet.manual_vs_rule`: manual entries on accounts predominantly posted by
/// deterministic rules.
pub struct ManualVsRule {
    params: Params,
}
procedure_boilerplate!(ManualVsRule, "jet.manual_vs_rule");

impl Procedure for ManualVsRule {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        1
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        _book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let min_rule_bps = i128::from(self.params.get_u32("min_rule_share_bps")?);
        let min_acct_entries = u64::from(self.params.get_u32("min_account_entries")?);
        let mut live = snapshot.live_postings()?;
        live.sort_by_key(|e| e.vid);
        let mut acct_totals: BTreeMap<VId, u64> = BTreeMap::new();
        let mut acct_rules: BTreeMap<VId, u64> = BTreeMap::new();
        let mut manual_entries: Vec<(VId, Vec<VId>)> = Vec::new();
        for e in &live {
            work.entry()?;
            let is_rule = matches!(e.entry.proposal.origin, EntryOrigin::Rule { .. });
            let is_manual = matches!(e.entry.proposal.origin, EntryOrigin::Intent { .. });
            let mut accts: Vec<VId> = Vec::new();
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                if snapshot.accounts.contains_key(&leg.account_ref) {
                    accts.push(leg.account_ref);
                }
            }
            accts.sort_unstable();
            accts.dedup();
            for &acct in &accts {
                *acct_totals.entry(acct).or_insert(0) += 1;
                if is_rule {
                    *acct_rules.entry(acct).or_insert(0) += 1;
                }
            }
            if is_manual {
                manual_entries.push((e.vid, accts));
            }
        }
        let mut out = Vec::new();
        for (vid, accts) in manual_entries {
            work.compare(1)?;
            for acct in accts {
                let total = acct_totals.get(&acct).copied().unwrap_or(0);
                if total < min_acct_entries {
                    continue;
                }
                let rules = acct_rules.get(&acct).copied().unwrap_or(0);
                let share_bps =
                    amount_share_bps(i128::from(rules), i128::from(total), "rule share")?;
                if share_bps >= min_rule_bps {
                    out.push(finding(
                        Self::ID,
                        Severity::Medium,
                        Statistic {
                            name: "rule_share_bps".into(),
                            value: share_bps,
                            scale: 0,
                            population: total,
                        },
                        vec![Cite::Entry(vid), Cite::Account(acct)],
                        format!(
                            "manual entry on an account where {rules} of {total} postings ({share_bps} bps) are rule-derived"
                        ),
                    ));
                    break;
                }
            }
        }
        Ok(out)
    }
}

/// `jet.large_round_reversals`: round-amount postings that are reversed in a
/// subsequent period within `window_days`.
pub struct LargeRoundReversals {
    params: Params,
}
procedure_boilerplate!(LargeRoundReversals, "jet.large_round_reversals");

impl Procedure for LargeRoundReversals {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        1
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let power = self.params.get_u32("round_power")?;
        if power > 30 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "round_power".into(),
                message: "must be at most 30".into(),
            });
        }
        let factor = 10i128
            .checked_pow(power)
            .ok_or(LanternError::Overflow("round factor"))?;
        let window = i64::from(self.params.get_u32("window_days")?);
        let mut by_vid: BTreeMap<VId, &crate::snapshot::SnapshotEntry> = BTreeMap::new();
        for e in &snapshot.entries {
            work.entry()?;
            by_vid.insert(e.vid, e);
        }
        let population = snapshot.entries.len() as u64;
        let mut out = Vec::new();
        for (&rev_vid, &rev) in &by_vid {
            if rev.entry.proposal.class != fa_model::EntryClass::REVERSAL {
                continue;
            }
            for sup in &rev.entry.proposal.supersession {
                if sup.kind != fa_model::SupersessionKind::Reverses {
                    continue;
                }
                let Some(&orig) = by_vid.get(&sup.target.vid) else {
                    continue;
                };
                work.compare(1)?;
                if orig.period.is_empty() || rev.period.is_empty() || orig.period == rev.period {
                    continue;
                }
                let days = i64::from(rev.entry.proposal.effective_date.0)
                    - i64::from(orig.entry.proposal.effective_date.0);
                if !(0..=window).contains(&days) {
                    continue;
                }
                let mut has_round = false;
                for leg in &orig.entry.proposal.legs {
                    work.leg()?;
                    let Some(unit) = book.units.get(leg.amount.unit) else {
                        return Err(KernelError::Corrupt(
                            "a leg names an unregistered unit".into(),
                        )
                        .into());
                    };
                    let base = unit
                        .one()
                        .checked_mul(factor)
                        .ok_or(LanternError::Overflow("round base"))?;
                    let m = leg.amount.mantissa;
                    if m != 0 && m.checked_rem(base) == Some(0) {
                        has_round = true;
                    }
                }
                if has_round {
                    let mut cites = vec![Cite::Entry(orig.vid), Cite::Entry(rev_vid)];
                    cites.sort_by_key(|c| match c {
                        Cite::Entry(v) => v.0,
                        _ => 0,
                    });
                    out.push(finding(
                        Self::ID,
                        Severity::High,
                        Statistic::count("days_to_reversal", days as u64, population),
                        cites,
                        format!(
                            "round-amount entry in {} reversed {} day(s) later in {}",
                            orig.period, days, rev.period
                        ),
                    ));
                }
            }
        }
        Ok(out)
    }
}

/// `jet.suspense_aging`: accounts holding the `suspense` role with uncleared
/// items older than `max_age_days`. Version 3 ages the native settlement
/// fold's residuals; version 2 aged an account's first-ever posting.
pub struct SuspenseAging {
    params: Params,
}
procedure_boilerplate!(SuspenseAging, "jet.suspense_aging");

fn suspense_entry_cites(mut items: Vec<(fa_time::DateDay, VId)>) -> Vec<Cite> {
    // Retain an entry that explains the age even when the citation budget is
    // exhausted. Selection follows age, but final citation order follows VID.
    items.sort_unstable();
    let mut entries = BTreeSet::new();
    for (_, vid) in items {
        if entries.len() == MAX_CITES - 1 {
            break;
        }
        entries.insert(vid);
    }
    entries.into_iter().map(Cite::Entry).collect()
}

impl Procedure for SuspenseAging {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        3
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        _book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        struct OpenBalance {
            net: i128,
            oldest: fa_time::DateDay,
            entry_vids: Vec<(fa_time::DateDay, VId)>,
        }

        let max_age = i64::from(self.params.get_u32("max_age_days")?);
        let suspense_vids = snapshot.role_population(Self::ID)?;
        let live = snapshot.live_postings_through(snapshot.coordinate.effective_through)?;
        let population = live.len() as u64;
        let as_of = snapshot
            .coordinate
            .effective_through
            .or_else(|| live.iter().map(|e| e.entry.proposal.effective_date).max());
        let Some(as_of) = as_of else {
            return Ok(Vec::new());
        };
        // Reuse the authoritative application/lineage fold. Do not equate
        // opposing legs with a settlement, or let cleared history age a new
        // item. Charge the complete input and conservative tree/sort work
        // before folding; a budget refusal never runs the uncharged fold.
        let mut entries = Vec::with_capacity(snapshot.entries.len());
        let mut input_size = snapshot.entries.len() as u64;
        for e in &snapshot.entries {
            work.entry()?;
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                input_size = input_size.saturating_add(1);
                for _ in &leg.settles {
                    work.compare(1)?;
                    input_size = input_size.saturating_add(1);
                }
            }
            entries.push((e.vid, e.entry.clone(), e.recorded_at));
        }
        let ordering = input_size
            .saturating_mul(u64::from(input_size.max(1).ilog2()) + 1)
            .saturating_mul(8);
        work.compare(ordering)?;
        let items = fa_registers::open_items::history::open_items_from_entries(
            entries,
            None,
            snapshot.coordinate.effective_through,
        )?;
        let mut balances: BTreeMap<(VId, u32), OpenBalance> = BTreeMap::new();
        for item in items {
            work.leg()?;
            if item.open == 0 || !suspense_vids.contains(&item.account) {
                continue;
            }
            let signed = signed_leg(item.side, item.open)?;
            let entry = balances
                .entry((item.account, item.unit_id))
                .or_insert(OpenBalance {
                    net: 0,
                    oldest: item.effective_date,
                    entry_vids: Vec::new(),
                });
            entry.net = entry
                .net
                .checked_add(signed)
                .ok_or(LanternError::Overflow("suspense open balance"))?;
            if item.effective_date < entry.oldest {
                entry.oldest = item.effective_date;
            }
            entry.entry_vids.push((item.effective_date, item.entry));
        }
        let mut out = Vec::new();
        for (
            (acct_vid, unit),
            OpenBalance {
                net,
                oldest,
                entry_vids,
            },
        ) in balances
        {
            work.compare(1)?;
            // The full difference of two i32 day coordinates and twice a
            // registered u32 threshold both fit exactly in i64.
            let age = i64::from(as_of.0) - i64::from(oldest.0);
            if age > max_age {
                let mut cites = vec![Cite::Account(acct_vid)];
                cites.extend(suspense_entry_cites(entry_vids));
                let severity = if age > max_age.saturating_mul(2) {
                    Severity::High
                } else {
                    Severity::Medium
                };
                out.push(finding(
                    Self::ID,
                    severity,
                    Statistic::count("age_days", age as u64, population),
                    cites,
                    format!(
                        "suspense/clearing account retains uncleared items with net balance {net} in unit {unit} aged {age} day(s) (max_age_days {max_age}); opposing items are not implicitly settled"
                    ),
                ));
            }
        }
        Ok(out)
    }
}

/// `jet.intercompany_unmatched`: live postings on accounts holding the
/// `intercompany` role without a reciprocal matching balance in the same
/// period and unit. Version 2 selects by role; version 1 guessed from code
/// and name tokens.
pub struct IntercompanyUnmatched {
    params: Params,
}
procedure_boilerplate!(IntercompanyUnmatched, "jet.intercompany_unmatched");

impl Procedure for IntercompanyUnmatched {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        2
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let ic_vids = snapshot.role_population(Self::ID)?;
        let mut live = snapshot.live_postings()?;
        live.sort_by_key(|e| e.vid);
        let population = live.len() as u64;
        type Tally = (i128, Vec<VId>, Vec<VId>);
        let mut by_period_unit: BTreeMap<(String, fa_money::UnitId), Tally> = BTreeMap::new();
        for e in &live {
            work.entry()?;
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                if !ic_vids.contains(&leg.account_ref) {
                    continue;
                }
                let signed = signed_leg(leg.side, leg.amount.mantissa)?;
                let bucket = by_period_unit
                    .entry((e.period.clone(), leg.amount.unit))
                    .or_insert((0, Vec::new(), Vec::new()));
                bucket.0 = bucket
                    .0
                    .checked_add(signed)
                    .ok_or(LanternError::Overflow("intercompany balance"))?;
                bucket.1.push(e.vid);
                bucket.2.push(leg.account_ref);
            }
        }
        let mut out = Vec::new();
        for ((period, unit_id), (net, mut entry_vids, mut acct_vids)) in by_period_unit {
            work.compare(1)?;
            if net == 0 {
                continue;
            }
            let scale = crate::unit_scale(book, unit_id.0)?;
            // The bucket net may be i128::MIN (cross-account sums are not
            // register cells); its magnitude is a typed overflow, not a panic.
            let magnitude = amount_magnitude(net, "intercompany balance")?;
            entry_vids.sort_unstable();
            entry_vids.dedup();
            acct_vids.sort_unstable();
            acct_vids.dedup();
            let mut cites: Vec<Cite> = entry_vids.into_iter().map(Cite::Entry).collect();
            cites.extend(acct_vids.into_iter().map(Cite::Account));
            if !period.is_empty() && snapshot.periods.contains_key(&period) {
                cites.push(Cite::Period(period.clone()));
            }
            cites.truncate(MAX_CITES);
            out.push(finding(
                Self::ID,
                Severity::High,
                Statistic {
                    name: "unmatched_mantissa".into(),
                    value: magnitude,
                    scale,
                    population,
                },
                cites,
                format!(
                    "intercompany postings in period `{period}` have unmatched net balance {net}"
                ),
            ));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod suspense_tests {
    use super::*;

    /// Pure citation selection, not fabricated journal entries: the oldest
    /// item has the greatest VID and must survive a saturated citation budget.
    #[test]
    fn bounded_citations_keep_an_oldest_item_and_ignore_input_order() {
        let oldest = VId(u128::MAX);
        let mut items: Vec<_> = (0..=MAX_CITES)
            .map(|id| (fa_time::DateDay(90), VId(u128::try_from(id).unwrap())))
            .collect();
        items.extend([(fa_time::DateDay(0), oldest); 2]);
        let cites = suspense_entry_cites(items.clone());
        assert_eq!(cites.len(), MAX_CITES - 1);
        assert_eq!(cites.first(), Some(&Cite::Entry(VId(0))));
        assert_eq!(cites.last(), Some(&Cite::Entry(oldest)));
        assert!(!cites.contains(&Cite::Entry(VId(u128::try_from(MAX_CITES - 2).unwrap()))));
        items.reverse();
        assert_eq!(suspense_entry_cites(items), cites);
    }
}
