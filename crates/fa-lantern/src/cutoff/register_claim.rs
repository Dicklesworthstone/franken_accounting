//! Exact cells and effective prefixes for `RegisterEquals` comparisons, and
//! whole account balances for `ClosingBalance` comparisons.
//!
//! The native register is a gross period fold. Supersession never deletes a
//! posting from that fold: a reversal contributes in its own period and day.
//! Resolve entities exactly as `fa_registers::entity::entity_of` does, from
//! declared balancing entities and the legal-entity dimension, not REA metadata.

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::attestation::{AttestationClaim, ClosingBalanceClaim, RegisterEqualsClaim};
use fa_journal::genesis::BookContext;
use fa_journal::rows::PeriodRow;
use fa_model::{LEGAL_ENTITY_DIMENSION, LegPayload};
use fa_money::{Unit, UnitId};
use fa_time::{DateDay, PeriodKind};
use fgdb_types::{CommitSeq, VId};

use crate::amount::signed_leg;
use crate::{Cite, LanternError, MAX_CITES, Meter, Snapshot};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct CellKey {
    pub account: VId,
    pub period: String,
    pub unit_id: u32,
    pub entity: Option<VId>,
}

pub(crate) struct CellScope<'a> {
    entities: &'a BTreeMap<String, VId>,
    names: BTreeMap<VId, &'a str>,
    implicit: Option<VId>,
}

impl<'a> CellScope<'a> {
    pub fn new(snapshot: &'a Snapshot) -> Self {
        let entities = &snapshot.declared_entities;
        Self {
            entities,
            names: entities.iter().map(|(k, v)| (*v, k.as_str())).collect(),
            implicit: (entities.len() == 1)
                .then(|| entities.values().next().copied())
                .flatten(),
        }
    }

    pub fn leg_entity(&self, leg: &LegPayload) -> Option<VId> {
        leg.dimension_set
            .iter()
            .find(|(dimension, _)| *dimension == LEGAL_ENTITY_DIMENSION)
            .filter(|(_, value)| self.names.contains_key(value))
            .map(|(_, value)| *value)
            .or(self.implicit)
    }

    pub fn leg_key(&self, period: &str, leg: &LegPayload) -> CellKey {
        CellKey {
            account: leg.account_ref,
            period: period.into(),
            unit_id: leg.amount.unit.0,
            entity: self.leg_entity(leg),
        }
    }

    pub fn claim_key(
        &self,
        procedure: &'static str,
        attestation: VId,
        claim: &RegisterEqualsClaim,
    ) -> Result<CellKey, LanternError> {
        Ok(CellKey {
            account: claim.account,
            period: claim.period.clone(),
            unit_id: claim.unit_id,
            entity: self.claimed_entity(procedure, attestation, claim.entity.as_deref())?,
        })
    }

    /// `None` denotes the unassigned cell, even in a single-entity book.
    /// Native untagged postings in that book belong to its implicit entity.
    pub fn claimed_entity(
        &self,
        procedure: &'static str,
        attestation: VId,
        entity: Option<&str>,
    ) -> Result<Option<VId>, LanternError> {
        entity
            .map(|code| {
                self.entities
                    .get(code)
                    .copied()
                    .ok_or_else(|| LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "attestation".into(),
                        message: format!(
                            "attestation {:032x} names entity `{code}`, which this book does not declare",
                            attestation.0
                        ),
                    })
            })
            .transpose()
    }

    pub fn entity_name(&self, entity: Option<VId>) -> &str {
        entity
            .and_then(|value| self.names.get(&value).copied())
            .unwrap_or("<unassigned>")
    }
}

struct Contribution {
    day: DateDay,
    entry: VId,
    ordinal: usize,
    net: i128,
}

/// Per-cell, day-ordered prefix nets. Claim lookup is logarithmic; only the
/// contributing entries of a nonzero finding need to be visited again to cite.
pub(crate) struct PostedFold {
    cells: BTreeMap<CellKey, Vec<Contribution>>,
}

impl PostedFold {
    pub fn read(
        snapshot: &Snapshot,
        scope: &CellScope<'_>,
        work: &mut Meter<'_>,
    ) -> Result<Self, LanternError> {
        let mut cells: BTreeMap<CellKey, Vec<Contribution>> = BTreeMap::new();
        for entry in &snapshot.entries {
            work.entry()?;
            if !entry.posts()
                || snapshot
                    .coordinate
                    .effective_through
                    .is_some_and(|day| entry.entry.proposal.effective_date > day)
            {
                continue;
            }
            for (ordinal, leg) in entry.entry.proposal.legs.iter().enumerate() {
                work.leg()?;
                cells
                    .entry(scope.leg_key(&entry.period, leg))
                    .or_default()
                    .push(Contribution {
                        day: entry.entry.proposal.effective_date,
                        entry: entry.vid,
                        ordinal,
                        net: signed_leg(leg.side, leg.amount.mantissa)?,
                    });
            }
        }
        for contributions in cells.values_mut() {
            let n = u64::try_from(contributions.len()).unwrap_or(u64::MAX);
            work.compare(n.saturating_mul(u64::from(n.max(1).ilog2()) + 1))?;
            contributions.sort_by_key(|c| (c.day, c.entry, c.ordinal));
            let mut net = 0i128;
            for contribution in contributions {
                work.compare(1)?;
                net = net
                    .checked_add(contribution.net)
                    .ok_or(LanternError::Overflow("RegisterEquals gross period prefix"))?;
                contribution.net = net;
            }
        }
        Ok(Self { cells })
    }

    pub fn at(
        &self,
        key: &CellKey,
        day: DateDay,
        work: &mut Meter<'_>,
    ) -> Result<CellAt<'_>, LanternError> {
        let entries = self.cells.get(key).map_or(&[][..], Vec::as_slice);
        Ok(CellAt {
            contributions: through(entries, |c| c.day, day, work)?,
        })
    }
}

/// The leading run of the day-ordered `rows` dated on or before `day`.
fn through<'r, T>(
    rows: &'r [T],
    dated: impl Fn(&T) -> DateDay,
    day: DateDay,
    work: &mut Meter<'_>,
) -> Result<&'r [T], LanternError> {
    let (mut lo, mut hi) = (0, rows.len());
    while lo < hi {
        work.compare(1)?;
        let mid = lo + (hi - lo) / 2;
        if dated(&rows[mid]) <= day {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    Ok(&rows[..lo])
}

fn unit_of(book: &BookContext, unit: UnitId) -> Result<&Unit, LanternError> {
    book.units.get(unit).ok_or_else(|| {
        fa_journal::KernelError::Corrupt("a leg or claim names an unregistered unit".into()).into()
    })
}

/// An account, a unit code (all its precision versions) and an entity.
type ClosingKey<'a> = (VId, &'a str, Option<VId>);

struct ClosingPosting {
    day: DateDay,
    entry: VId,
    /// The sequence from which it counts, for a migrated entry its run's
    /// finalization.
    counts_from: CommitSeq,
    /// Its own net at first; after sorting, the balance through it.
    net: i128,
}

/// The postings behind every balance a `ClosingBalance` claim states, from
/// the book's first day and across periods. Amounts are held in the latest
/// precision version of the claim's unit, so that a claim made before a
/// change of precision compares with postings made after it.
pub(crate) struct ClosingFold<'a> {
    book: &'a BookContext,
    latest: BTreeMap<&'a str, UnitId>,
    cells: BTreeMap<ClosingKey<'a>, Vec<ClosingPosting>>,
}

/// One closing claim beside the balance this snapshot holds for it, both
/// stated in `unit`.
pub(crate) struct ClosingAt<'f> {
    pub entity: Option<VId>,
    pub unit: UnitId,
    pub claimed: i128,
    pub net: i128,
    postings: &'f [ClosingPosting],
}

impl<'a> ClosingFold<'a> {
    /// `None`, and no pass over the entries, when nothing attests a closing
    /// balance.
    pub fn read(
        snapshot: &Snapshot,
        book: &'a BookContext,
        scope: &CellScope<'_>,
        work: &mut Meter<'_>,
    ) -> Result<Option<Self>, LanternError> {
        let mut wanted: BTreeSet<(VId, &str)> = BTreeSet::new();
        for stored in snapshot.attestations.values() {
            if let AttestationClaim::ClosingBalance(claim) = &stored.attestation.claim {
                let unit = unit_of(book, claim.balance.unit)?;
                wanted.insert((claim.account, unit.code.as_str()));
            }
        }
        if wanted.is_empty() {
            return Ok(None);
        }
        let mut versions: BTreeMap<&str, (u16, UnitId)> = BTreeMap::new();
        for (id, unit) in book.units.iter() {
            let latest = versions
                .entry(unit.code.as_str())
                .or_insert((unit.version, id));
            *latest = (*latest).max((unit.version, id));
        }
        let mut fold = Self {
            book,
            latest: versions
                .into_iter()
                .map(|(code, (_, id))| (code, id))
                .collect(),
            cells: BTreeMap::new(),
        };
        let finalized = finalizations(snapshot, work)?;
        for entry in &snapshot.entries {
            work.compare(1)?;
            if !entry.posts() {
                continue;
            }
            for leg in &entry.entry.proposal.legs {
                work.compare(1)?;
                let code = unit_of(book, leg.amount.unit)?.code.as_str();
                if !wanted.contains(&(leg.account_ref, code)) {
                    continue;
                }
                let net =
                    fold.stated(leg.amount.unit, signed_leg(leg.side, leg.amount.mantissa)?)?;
                let counts_from =
                    fa_registers::contribution_seq(&entry.entry, entry.recorded_at, &finalized)?;
                fold.cells
                    .entry((leg.account_ref, code, scope.leg_entity(leg)))
                    .or_default()
                    .push(ClosingPosting {
                        day: entry.entry.proposal.effective_date,
                        entry: entry.vid,
                        counts_from,
                        net,
                    });
            }
        }
        for postings in fold.cells.values_mut() {
            let n = u64::try_from(postings.len()).unwrap_or(u64::MAX);
            work.compare(n.saturating_mul(u64::from(n.max(1).ilog2()) + 2))?;
            postings.sort_by_key(|p| (p.day, p.entry));
            let mut net = 0i128;
            for posting in postings {
                net = net
                    .checked_add(posting.net)
                    .ok_or(LanternError::Overflow("ClosingBalance posted balance"))?;
                posting.net = net;
            }
        }
        Ok(Some(fold))
    }

    /// The latest version of `unit`'s code.
    pub fn latest_of(&self, unit: UnitId) -> Result<UnitId, LanternError> {
        let code = unit_of(self.book, unit)?.code.as_str();
        Ok(self.latest.get(code).copied().unwrap_or(unit))
    }

    /// `mantissa` of `unit`, restated in the latest version of its code: an
    /// exact power of ten, the only conversion between versions (plan §4.4).
    fn stated(&self, unit: UnitId, mantissa: i128) -> Result<i128, LanternError> {
        let latest = unit_of(self.book, self.latest_of(unit)?)?;
        latest
            .scale
            .checked_sub(unit_of(self.book, unit)?.scale)
            .and_then(|places| 10i128.checked_pow(u32::from(places)))
            .and_then(|factor| mantissa.checked_mul(factor))
            .ok_or(LanternError::Overflow("ClosingBalance unit precision"))
    }

    pub fn at(
        &self,
        scope: &CellScope<'_>,
        procedure: &'static str,
        attestation: VId,
        claim: &ClosingBalanceClaim,
        work: &mut Meter<'_>,
    ) -> Result<ClosingAt<'_>, LanternError> {
        let entity = scope.claimed_entity(procedure, attestation, claim.entity.as_deref())?;
        let code = unit_of(self.book, claim.balance.unit)?.code.as_str();
        let postings = self
            .cells
            .get(&(claim.account, code, entity))
            .map_or(&[][..], Vec::as_slice);
        let postings = through(postings, |p| p.day, claim.as_of_effective, work)?;
        Ok(ClosingAt {
            entity,
            unit: self.latest_of(claim.balance.unit)?,
            claimed: self.stated(claim.balance.unit, claim.balance.mantissa)?,
            net: postings.last().map_or(0, |p| p.net),
            postings,
        })
    }
}

impl ClosingAt<'_> {
    /// The claim's cell, under the period its day falls in, for citations.
    pub fn key(&self, snapshot: &Snapshot, claim: &ClosingBalanceClaim) -> CellKey {
        CellKey {
            account: claim.account,
            period: period_of(snapshot, claim.as_of_effective)
                .map_or_else(String::new, |p| p.code.clone()),
            unit_id: self.unit.0,
            entity: self.entity,
        }
    }

    /// The entries this balance counts that did not count at `evaluated`. A
    /// closing claim is recorded only if it equals the fold at `evaluated`,
    /// so these are all that can have moved the balance since. Citing every
    /// entry the account ever held would overflow a finding on any real book.
    pub fn later(
        &self,
        evaluated: CommitSeq,
        work: &mut Meter<'_>,
    ) -> Result<BTreeSet<VId>, LanternError> {
        let mut entries = BTreeSet::new();
        for posting in self.postings {
            work.compare(1)?;
            if posting.counts_from > evaluated {
                entries.insert(posting.entry);
            }
        }
        Ok(entries)
    }
}

/// The finalization of every migration run this snapshot sees.
pub(crate) fn finalizations(
    snapshot: &Snapshot,
    work: &mut Meter<'_>,
) -> Result<BTreeMap<VId, CommitSeq>, LanternError> {
    work.compare(u64::try_from(snapshot.entries.len()).unwrap_or(u64::MAX))?;
    Ok(fa_registers::migration_finalizations(
        snapshot.entries.iter().map(|e| (&e.entry, e.recorded_at)),
    )?)
}

/// The period `day` falls in: the normal one where an opening, adjustment or
/// closing period shares the day.
pub(crate) fn period_of(snapshot: &Snapshot, day: DateDay) -> Option<&PeriodRow> {
    let covers = |p: &&PeriodRow| p.start <= day && day < p.end;
    let normal = |p: &&PeriodRow| covers(p) && p.kind == PeriodKind::Normal;
    let periods = || snapshot.periods.values();
    periods().find(normal).or_else(|| periods().find(covers))
}

pub(crate) struct CellAt<'a> {
    contributions: &'a [Contribution],
}

impl CellAt<'_> {
    pub fn net(&self) -> i128 {
        self.contributions.last().map_or(0, |c| c.net)
    }

    pub fn entries(&self, work: &mut Meter<'_>) -> Result<BTreeSet<VId>, LanternError> {
        let mut entries = BTreeSet::new();
        for contribution in self.contributions {
            work.compare(1)?;
            entries.insert(contribution.entry);
        }
        Ok(entries)
    }
}

/// A comparison is useful only if every participating entry and the asserted
/// baseline can be named. Never turn citation overflow into partial evidence.
pub(crate) fn cites(
    procedure: &'static str,
    snapshot: &Snapshot,
    key: &CellKey,
    attestation: Option<VId>,
    entries: BTreeSet<VId>,
) -> Result<Vec<Cite>, LanternError> {
    let mut cites = Vec::new();
    if let Some(vid) = attestation {
        cites.push(Cite::Attestation(vid));
    }
    cites.push(Cite::Account(key.account));
    if snapshot.periods.contains_key(&key.period) {
        cites.push(Cite::Period(key.period.clone()));
    }
    if entries.len() > MAX_CITES - cites.len() {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "citations".into(),
            message: format!(
                "register comparison needs {} entry citations, more than one finding carries ({MAX_CITES}); no entry is omitted and no partial run is returned",
                entries.len()
            ),
        });
    }
    cites.extend(entries.into_iter().map(Cite::Entry));
    Ok(cites)
}
