//! Cutoff, reconciliation, completeness, and audit procedures (plan §11.4, §11.7;
//! beads fa-nlu, fa-g6rj).

mod attribution;
mod intercompany;
mod investor_transfers;
mod reconciliation_arithmetic;
pub(crate) mod register_claim;

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::KernelError;
use fa_journal::attestation::{AttestationClaim, ClosingBalanceClaim, review_vid};
use fa_journal::genesis::BookContext;
use fa_model::rea::SCHEMA_CHANGE_UPDATE_PARTY_IDENTIFIERS;
use fa_model::{
    AccountType, ControlPayload, EntryClass, LegPayload, PARTY_DIMENSION, PartyIdentifierUpdate,
    PartyKind,
};

use attribution::{Leg, Named, attribute, named, owners};
use fa_money::{Side, UnitId};
use fa_time::{DateDay, PeriodState, Weekday};
use fgdb_types::{CommitSeq, VId};

use crate::amount::{
    amount_difference, amount_magnitude, amount_scaled_bps, amount_share_bps, amount_sum,
    largest_remainder, ratio_cmp, signed_leg, wide_product,
};
use crate::jet::{finding, procedure_boilerplate};
use crate::{
    Cite, Finding, LanternError, MAX_CITES, Meter, Params, Procedure, ProcedureDetail, Severity,
    Snapshot, SnapshotEntry, Statistic,
};

/// `cutoff.period_boundary`.
pub struct PeriodBoundary {
    params: Params,
}
procedure_boilerplate!(PeriodBoundary, "cutoff.period_boundary");

impl Procedure for PeriodBoundary {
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
        let mut hits = Vec::new();
        for e in snapshot.live_postings()? {
            work.entry()?;
            let Some(document_date) = e.entry.proposal.document_date else {
                continue;
            };
            population += 1;
            let document_period = snapshot.document_period_code_of(
                book,
                document_date,
                e.entry
                    .proposal
                    .effective_period
                    .as_ref()
                    .map(|p| p.code.as_str()),
            )?;
            if document_period != e.period {
                let days = (i64::from(document_date.0)
                    - i64::from(e.entry.proposal.effective_date.0))
                .unsigned_abs();
                hits.push((e.vid, e.period.clone(), document_period, days));
            }
        }
        Ok(hits
            .into_iter()
            .map(|(vid, effective_period, document_period, days)| {
                let mut cites = vec![Cite::Entry(vid), Cite::Period(effective_period.clone())];
                // The document's period is cited only when the calendar has
                // generated it; otherwise it is named in the narrative only.
                if snapshot.periods.contains_key(&document_period) {
                    cites.push(Cite::Period(document_period.clone()));
                }
                finding(
                    Self::ID,
                    Severity::Medium,
                    Statistic::count("days_between_dates", days, population),
                    cites,
                    format!(
                        "document dated in period {document_period}, effective in period {effective_period}, {days} day(s) apart"
                    ),
                )
            })
            .collect())
    }
}

/// `recon.intercompany` (plan §11.4, `FA-EVID-L41`, `claim = "statistical"`):
/// exact intercompany reciprocal balance reconciliation over the accounts
/// holding a declared role. Version 3 validates the journal's atomic pair
/// declarations and reports each uncovered live role leg independently.
/// Version 2 retains the aggregate period/unit screen for historical replay;
/// version 1 guessed from code and name tokens.
pub struct ReconIntercompany {
    params: Params,
    version: u16,
}
procedure_boilerplate!(ReconIntercompany, "recon.intercompany", 3);

impl Procedure for ReconIntercompany {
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
        if self.version == 3 {
            return intercompany::run(snapshot, book, work);
        }
        // Preserve v2's original role and effective-date behavior.
        let intercompany = snapshot.roles.accounts_with("intercompany");
        if intercompany.is_empty() {
            return Err(LanternError::RoleUnassigned {
                procedure: Self::ID.into(),
                role: "intercompany".into(),
            });
        }
        let mut live = snapshot.live_postings()?;
        live.sort_by_key(|e| e.vid);

        // Key: (period, unit_id) -> (signed_net, BTreeSet<Account VId>, BTreeSet<Entry VId>)
        type Bucket = (i128, BTreeSet<VId>, BTreeSet<VId>);
        let mut buckets: BTreeMap<(String, u32), Bucket> = BTreeMap::new();
        let mut population = 0u64;

        for e in &live {
            work.entry()?;
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                if !intercompany.contains(&leg.account_ref) {
                    continue;
                }
                population += 1;
                let signed = signed_leg(leg.side, leg.amount.mantissa)?;
                let b = buckets
                    .entry((e.period.clone(), leg.amount.unit.0))
                    .or_default();
                b.0 =
                    b.0.checked_add(signed)
                        .ok_or(LanternError::Overflow("intercompany balance sum"))?;
                b.1.insert(leg.account_ref);
                b.2.insert(e.vid);
            }
        }

        let mut out = Vec::new();
        for ((period, unit_id), (net, accts, entries)) in buckets {
            work.compare(1)?;
            if net == 0 {
                continue;
            }
            let mut cites: Vec<Cite> = accts.into_iter().map(Cite::Account).collect();
            if snapshot.periods.contains_key(&period) {
                cites.push(Cite::Period(period.clone()));
            }
            for evid in entries {
                if cites.len() < MAX_CITES {
                    cites.push(Cite::Entry(evid));
                }
            }
            cites.truncate(MAX_CITES);
            let scale = crate::unit_scale(book, unit_id)?;
            let mag = reconciliation_arithmetic::discrepancy(net, 0)
                .ok_or(LanternError::Overflow("intercompany imbalance magnitude"))?;
            out.push(finding(
                Self::ID,
                Severity::Critical,
                Statistic {
                    name: "intercompany_imbalance".into(),
                    value: mag,
                    scale,
                    population,
                },
                cites,
                format!(
                    "intercompany reciprocal balance in period {period} unit {unit_id} is out of balance by signed net {net}"
                ),
            ));
        }
        for finding in &mut out {
            finding.version = self.version;
        }
        Ok(out)
    }
}

/// `recon.lapping` (plan §11.4, `FA-EVID-L42`): receivables/payables lapping
/// detector. Flags sequential settlements on an account holding the
/// `receivable` or `payable` role where party B's receipt/credit is recorded
/// within `window_days` of party A's open item while party A's settlement is
/// delayed and applied after party B's receipt. Version 2 selects by role;
/// version 1 guessed from code and name tokens (fa-kxc4).
/// Version 3 preserves the full u32 window; explicit version 2 retains
/// its signed window arithmetic for historical certificate replay.
/// Version 4 indexes matching settlements and charges every candidate visit;
/// versions 2/3 retain their work transcripts while still observing
/// cancellation inside their nested scans.
pub struct ReconLapping {
    params: Params,
    version: u16,
}
procedure_boilerplate!(ReconLapping, "recon.lapping", 4);

impl Procedure for ReconLapping {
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
        let window_days = self.params.get_u32("window_days")?;
        if window_days == 0 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "window_days".into(),
                message: "must be >= 1".into(),
            });
        }
        let window = if self.version == 2 {
            i64::from(window_days as i32)
        } else {
            i64::from(window_days)
        };
        let gap = |later: DateDay, earlier: DateDay| -> Result<i64, LanternError> {
            if self.version == 2 {
                // Preserve every successful historical i32 subtraction.
                // Previously panicking spans have no saved result to replay.
                later
                    .0
                    .checked_sub(earlier.0)
                    .map(i64::from)
                    .ok_or(LanternError::Overflow("lapping day span"))
            } else {
                Ok(i64::from(later.0) - i64::from(earlier.0))
            }
        };

        let controls = snapshot.role_population(Self::ID)?;
        let mut pval_to_party: BTreeMap<VId, VId> = BTreeMap::new();
        for p in snapshot.rea.parties.values() {
            pval_to_party.insert(p.dimension_value_vid, p.vid);
            pval_to_party.insert(p.vid, p.vid);
        }

        let mut live = snapshot.live_postings()?;
        live.sort_by_key(|e| (e.entry.proposal.effective_date, e.vid));

        // Track per (account_vid, unit_id): sequence of (effective_date, entry_vid, side, party_vid, mag)
        #[derive(Clone, Copy)]
        struct ControlMovement {
            date: DateDay,
            entry: VId,
            side: Side,
            party: VId,
            mag: i128,
        }
        let mut streams: BTreeMap<(VId, u32), Vec<ControlMovement>> = BTreeMap::new();
        let mut population = 0u64;

        for e in &live {
            work.entry()?;
            let eff = e.entry.proposal.effective_date;
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                if !controls.contains(&leg.account_ref) {
                    continue;
                }
                let party = leg
                    .dimension_set
                    .iter()
                    .find_map(|(_, d)| pval_to_party.get(d).copied());
                let Some(party) = party else {
                    continue;
                };
                population += 1;
                streams
                    .entry((leg.account_ref, leg.amount.unit.0))
                    .or_default()
                    .push(ControlMovement {
                        date: eff,
                        entry: e.vid,
                        side: leg.side,
                        party,
                        mag: amount_magnitude(leg.amount.mantissa, "lapping leg magnitude")?,
                    });
            }
        }

        let mut out = Vec::new();
        let mut seen_triples: BTreeSet<(VId, VId, VId)> = BTreeSet::new();
        for ((acct_vid, _unit_id), movs) in &streams {
            let mut credits: BTreeMap<(VId, i128), Vec<usize>> = BTreeMap::new();
            if self.version == 4 {
                for (index, movement) in movs.iter().enumerate() {
                    work.compare(1)?;
                    if movement.side == Side::Credit {
                        credits
                            .entry((movement.party, movement.mag))
                            .or_default()
                            .push(index);
                    }
                }
            }
            // Look for lapping wave:
            // 1) Party A debit (invoice) at index i
            // 2) Party B (B != A) credit (cash receipt) at index j > i within window_days
            // 3) Party A credit (delayed settlement of A's invoice) at index k > j within window_days of j
            for i in 0..movs.len() {
                work.compare(1)?;
                if movs[i].side != Side::Debit {
                    continue;
                }
                let a = movs[i];
                let matching = credits.get(&(a.party, a.mag));
                if self.version == 4 && matching.is_none() {
                    continue;
                }
                for j in (i + 1)..movs.len() {
                    if self.version == 4 {
                        work.compare(1)?;
                    } else {
                        work.checkpoint()?;
                    }
                    if gap(movs[j].date, a.date)? > window {
                        break;
                    }
                    if movs[j].side != Side::Credit || movs[j].party == a.party {
                        continue;
                    }
                    let b = movs[j];
                    let settlement = if let Some(matching) = matching {
                        // The stream and each index are ordered by effective
                        // day then entry identity. The first credit after B's
                        // day is also after j and is exactly the first k the
                        // original scan could accept, including same-day ties.
                        let (mut low, mut high) = (0, matching.len());
                        while low < high {
                            work.compare(1)?;
                            let middle = low + (high - low) / 2;
                            if movs[matching[middle]].date <= b.date {
                                low = middle + 1;
                            } else {
                                high = middle;
                            }
                        }
                        if let Some(&index) = matching.get(low) {
                            work.compare(1)?;
                            let movement = &movs[index];
                            (gap(movement.date, b.date)? <= window).then_some(movement)
                        } else {
                            None
                        }
                    } else {
                        let mut settlement = None;
                        for movement in movs.iter().skip(j + 1) {
                            work.checkpoint()?;
                            if gap(movement.date, b.date)? > window {
                                break;
                            }
                            if movement.side == Side::Credit
                                && movement.party == a.party
                                && movement.date > b.date
                                && movement.mag == a.mag
                            {
                                settlement = Some(movement);
                                break;
                            }
                        }
                        settlement
                    };
                    if let Some(mov_k) = settlement {
                        let triple = (a.entry, b.entry, mov_k.entry);
                        if seen_triples.insert(triple) {
                            let delay_days = gap(mov_k.date, a.date)?.max(1) as u64;
                            let mut cites = vec![
                                Cite::Account(*acct_vid),
                                Cite::Entry(a.entry),
                                Cite::Entry(b.entry),
                                Cite::Entry(mov_k.entry),
                            ];
                            cites.dedup();
                            let code = snapshot
                                .accounts
                                .get(acct_vid)
                                .map_or("?", |ac| ac.code.as_str());
                            out.push(finding(
                                Self::ID,
                                Severity::High,
                                Statistic::count("settlement_delay_days", delay_days, population),
                                cites,
                                format!(
                                    "control account {code}: party open item settled {delay_days} day(s) after creation following an intervening credit from another party"
                                ),
                            ));
                        }
                    }
                }
            }
        }
        for finding in &mut out {
            finding.version = self.version;
        }
        Ok(out)
    }
}

/// The `ClosingBalance` attestations whose day `through` includes.
fn closing_claims(
    snapshot: &Snapshot,
    through: Option<DateDay>,
) -> impl Iterator<Item = (VId, &ClosingBalanceClaim)> {
    snapshot
        .attestations
        .iter()
        .filter_map(move |(vid, stored)| match &stored.attestation.claim {
            AttestationClaim::ClosingBalance(claim)
                if through.is_none_or(|day| claim.as_of_effective <= day) =>
            {
                Some((*vid, claim))
            }
            _ => None,
        })
}

/// `recon.attested_register_compare` (`FA-EVID-L43`, `claim = "invariant"`):
/// exact reconciliation between `RegisterEquals` attestations / mirrored
/// `Instrument` vertices and the posted journal fold at the snapshot coordinate.
/// Version 2 compares each claim's gross period activity in its exact entity
/// cell through its own as-of day; it never nets away a reversed source entry.
/// Not plan §12.2's `recon.book_to_book` (one book against another, every
/// difference explained by rule version), which needs multi-book (fa-259c);
/// this procedure compares one book with what was attested about it.
pub struct ReconAttestedRegisterCompare {
    params: Params,
}
procedure_boilerplate!(
    ReconAttestedRegisterCompare,
    "recon.attested_register_compare"
);

struct InstrumentUnitRun {
    // None means the entry posts several units to this account, and therefore
    // mismatches every instrument unit. Some(unit) means only that unit occurs.
    unit: Option<u32>,
    end: usize,
}

#[derive(Default)]
struct InstrumentAccountUnits {
    entries: Vec<VId>,
    runs: Vec<InstrumentUnitRun>,
    only_unit: BTreeMap<u32, usize>,
}

/// A live posting contributes once per mirrored account, even with repeated
/// legs or multiple units. Counts answer matching instruments without visiting
/// their entries; runs skip an arbitrarily long matching citation prefix.
#[derive(Default)]
struct InstrumentUnitIndex {
    accounts: BTreeMap<VId, InstrumentAccountUnits>,
}

impl InstrumentUnitIndex {
    fn read(
        snapshot: &Snapshot,
        live: &[&crate::SnapshotEntry],
        work: &mut Meter<'_>,
    ) -> Result<Self, LanternError> {
        let mut mirrored = BTreeSet::new();
        for instrument in snapshot.rea.instruments.values() {
            work.compare(1)?;
            mirrored.insert(instrument.mirrors_account);
        }
        if mirrored.is_empty() {
            return Ok(Self::default());
        }
        let mut observed: BTreeMap<VId, BTreeMap<VId, Option<u32>>> = BTreeMap::new();
        for entry in live {
            work.entry()?;
            for leg in &entry.entry.proposal.legs {
                work.leg()?;
                if !mirrored.contains(&leg.account_ref) {
                    continue;
                }
                work.compare(1)?;
                observed
                    .entry(leg.account_ref)
                    .or_default()
                    .entry(entry.vid)
                    .and_modify(|unit| {
                        if *unit != Some(leg.amount.unit.0) {
                            *unit = None;
                        }
                    })
                    .or_insert(Some(leg.amount.unit.0));
            }
        }
        let mut accounts = BTreeMap::new();
        for (account, observed) in observed {
            let mut index = InstrumentAccountUnits::default();
            for (entry, unit) in observed {
                work.compare(1)?;
                index.entries.push(entry);
                if let Some(unit) = unit {
                    *index.only_unit.entry(unit).or_default() += 1;
                }
                let end = index.entries.len();
                if let Some(run) = index.runs.last_mut()
                    && run.unit == unit
                {
                    run.end = end;
                } else {
                    index.runs.push(InstrumentUnitRun { unit, end });
                }
            }
            accounts.insert(account, index);
        }
        Ok(Self { accounts })
    }

    fn mismatches(
        &self,
        account: VId,
        unit: u32,
        work: &mut Meter<'_>,
    ) -> Result<(u64, Vec<VId>), LanternError> {
        let Some(index) = self.accounts.get(&account) else {
            return Ok((0, Vec::new()));
        };
        let count = index.entries.len() - index.only_unit.get(&unit).copied().unwrap_or(0);
        let mut cites = Vec::with_capacity(count.min(MAX_CITES - 1));
        if count > 0 {
            let mut start = 0;
            for run in &index.runs {
                work.compare(1)?;
                if run.unit != Some(unit) {
                    for entry in index.entries[start..run.end]
                        .iter()
                        .take(MAX_CITES - 1 - cites.len())
                    {
                        work.compare(1)?;
                        cites.push(*entry);
                    }
                }
                if cites.len() == MAX_CITES - 1 {
                    break;
                }
                start = run.end;
            }
        }
        Ok((count as u64, cites))
    }
}

impl Procedure for ReconAttestedRegisterCompare {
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
        let through = snapshot.coordinate.effective_through;
        let scope = register_claim::CellScope::new(snapshot);
        let posted = register_claim::PostedFold::read(snapshot, &scope, work)?;
        let mut out = Vec::new();
        let population = (snapshot.attestations.len() + snapshot.rea.instruments.len()) as u64;

        // The historical claim is unchanged. Compare its exact cell and day at
        // this recorded prefix, retaining every attestation as its own baseline.
        for (attestation, att) in &snapshot.attestations {
            work.compare(1)?;
            let AttestationClaim::RegisterEquals(claim) = &att.attestation.claim else {
                continue;
            };
            if through.is_some_and(|day| claim.as_of_effective > day) {
                continue;
            }
            let key = scope.claim_key(Self::ID, *attestation, claim)?;
            let cell = posted.at(&key, claim.as_of_effective, work)?;
            let fold_net = cell.net();
            if fold_net != claim.mantissa {
                let diff = reconciliation_arithmetic::discrepancy(fold_net, claim.mantissa).ok_or(
                    LanternError::Overflow("attested_register discrepancy magnitude"),
                )?;
                let cites = register_claim::cites(
                    Self::ID,
                    snapshot,
                    &key,
                    Some(*attestation),
                    cell.entries(work)?,
                )?;
                let scale = crate::unit_scale(book, claim.unit_id)?;
                let code = snapshot
                    .accounts
                    .get(&claim.account)
                    .map_or("?", |a| a.code.as_str());
                out.push(finding(
                    Self::ID,
                    Severity::Critical,
                    Statistic {
                        name: "attested_register_discrepancy".into(),
                        value: diff,
                        scale,
                        population: population.max(1),
                    },
                    cites,
                    format!(
                        "account {code} period {} unit {} entity {} as_of_effective={}: RegisterEquals attested {} at sequence {}; gross posted period fold at this snapshot is {fold_net} (discrepancy {diff}); the original evaluated prefix is not re-executed",
                        claim.period, claim.unit_id, scope.entity_name(key.entity),
                        claim.as_of_effective.0, claim.mantissa, claim.evaluated_known_at.0
                    ),
                ));
            }
        }

        // A closing claim states the whole balance at its day (fa-doxv).
        if let Some(balances) = register_claim::ClosingFold::read(snapshot, book, &scope, work)? {
            for (attestation, claim) in closing_claims(snapshot, through) {
                let at = balances.at(&scope, Self::ID, attestation, claim, work)?;
                if at.net == at.claimed {
                    continue;
                }
                let diff = reconciliation_arithmetic::discrepancy(at.net, at.claimed).ok_or(
                    LanternError::Overflow("attested_register discrepancy magnitude"),
                )?;
                let cites = register_claim::cites(
                    Self::ID,
                    snapshot,
                    &at.key(snapshot, claim),
                    Some(attestation),
                    at.later(claim.evaluated_known_at, work)?,
                )?;
                let code = snapshot
                    .accounts
                    .get(&claim.account)
                    .map_or("?", |a| a.code.as_str());
                out.push(finding(
                    Self::ID,
                    Severity::Critical,
                    Statistic {
                        name: "attested_register_discrepancy".into(),
                        value: diff,
                        scale: crate::unit_scale(book, at.unit.0)?,
                        population: population.max(1),
                    },
                    cites,
                    format!(
                        "account {code} unit {} entity {} at the end of {}: ClosingBalance attested {} at sequence {}; the posted balance at this snapshot is {} (discrepancy {diff}); the original evaluated prefix is not re-executed",
                        at.unit.0,
                        scope.entity_name(at.entity),
                        claim.as_of_effective,
                        at.claimed,
                        claim.evaluated_known_at.0,
                        at.net
                    ),
                ));
            }
        }

        // 2. Check every Instrument vertex mirroring an account for unit consistency
        let mut live = snapshot.live_postings_through(through)?;
        live.sort_by_key(|e| e.vid);
        let instrument_units = InstrumentUnitIndex::read(snapshot, &live, work)?;
        for inst in snapshot.rea.instruments.values() {
            work.compare(1)?;
            let (count, mismatched_entries) =
                instrument_units.mismatches(inst.mirrors_account, inst.unit.0, work)?;
            if count > 0 {
                let mut cites = vec![Cite::Account(inst.mirrors_account)];
                for evid in mismatched_entries {
                    cites.push(Cite::Entry(evid));
                }
                out.push(finding(
                    Self::ID,
                    Severity::Critical,
                    Statistic::count("instrument_unit_mismatch_entries", count, population.max(1)),
                    cites,
                    format!(
                        "instrument {} mirrors account in unit {}, but {count} posting(s) use a different unit",
                        inst.code, inst.unit.0
                    ),
                ));
            }
        }

        Ok(out)
    }
}

/// `completeness.unrecorded_liabilities` (plan §11.7, `FA-EVID-L44`, AU-C 500 / ISA 500):
/// cash disbursements or payable/expense entries recorded in a subsequent period
/// within `window_days` after the document's period end. Version 1 measured
/// document age instead and missed older invoices paid just after period end.
pub struct UnrecordedLiabilities {
    params: Params,
}
procedure_boilerplate!(UnrecordedLiabilities, "completeness.unrecorded_liabilities");

impl Procedure for UnrecordedLiabilities {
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
        let window_days = self.params.get_u32("window_days")?;
        if window_days == 0 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "window_days".into(),
                message: "must be >= 1".into(),
            });
        }
        let mut live = snapshot.live_postings()?;
        live.sort_by_key(|e| e.vid);
        let population = live.len() as u64;
        let mut out = Vec::new();

        for e in &live {
            work.entry()?;
            let eff = e.entry.proposal.effective_date;
            let Some(doc_date) = e.entry.proposal.document_date else {
                continue;
            };
            if doc_date >= eff {
                continue;
            }
            let document_period = snapshot.document_period_of(
                book,
                doc_date,
                e.entry
                    .proposal
                    .effective_period
                    .as_ref()
                    .map(|p| p.code.as_str()),
            )?;
            let doc_period = document_period.code;
            if doc_period == e.period {
                continue;
            }
            let Some(lag_days) = days_after_period_end(eff, document_period.end) else {
                continue;
            };
            if lag_days > window_days {
                continue;
            }
            // Must touch an expense or liability account (or credit cash for an obligation)
            let mut max_expense_or_liab: Option<(u32, i128, VId)> = None;
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                let Some(acct) = snapshot.accounts.get(&leg.account_ref) else {
                    continue;
                };
                if matches!(
                    AccountType(acct.account_type),
                    AccountType::EXPENSE | AccountType::LIABILITY
                ) {
                    let mag =
                        amount_magnitude(leg.amount.mantissa, "unrecorded liability magnitude")?;
                    if max_expense_or_liab.is_none_or(|(u, m, a)| {
                        mag > m || (mag == m && (leg.amount.unit.0, leg.account_ref) < (u, a))
                    }) {
                        max_expense_or_liab = Some((leg.amount.unit.0, mag, leg.account_ref));
                    }
                }
            }
            let Some((unit_id, mag, acct_vid)) = max_expense_or_liab else {
                continue;
            };
            let mut cites = vec![
                Cite::Entry(e.vid),
                Cite::Account(acct_vid),
                Cite::Period(e.period.clone()),
            ];
            if snapshot.periods.contains_key(&doc_period) {
                cites.push(Cite::Period(doc_period.clone()));
            }
            let scale = crate::unit_scale(book, unit_id)?;
            out.push(finding(
                Self::ID,
                Severity::High,
                Statistic {
                    name: "unrecorded_liability_amount".into(),
                    value: mag,
                    scale,
                    population,
                },
                cites,
                format!(
                    "obligation dated in prior period {doc_period} recorded in subsequent period {} ({lag_days} day(s) after prior period end, amount {mag})",
                    e.period
                ),
            ));
        }
        Ok(out)
    }
}

/// Civil days after the last included day of a half-open period. Its
/// exclusive end is day one, not day zero. Wide checked subtraction also
/// keeps extreme decoded dates from wrapping into the lookahead window.
fn days_after_period_end(date: DateDay, exclusive_end: DateDay) -> Option<u32> {
    let days = i64::from(date.0)
        .checked_sub(i64::from(exclusive_end.0))?
        .checked_add(1)?;
    u32::try_from(days).ok().filter(|days| *days > 0)
}

/// `events.subsequent` (plan §11.7, `FA-EVID-L45`, AS 2801 / IAS 10):
/// material postings, reversals, or restatements effective within `window_days`
/// after a closed or soft-closed period boundary (or superseding an entry in an
/// earlier period).
pub struct SubsequentEvents {
    params: Params,
}
procedure_boilerplate!(SubsequentEvents, "events.subsequent");

impl Procedure for SubsequentEvents {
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
        book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let window_days = self.params.get_u32("window_days")?;
        if window_days == 0 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "window_days".into(),
                message: "must be >= 1".into(),
            });
        }
        let min_amount = self.params.get("min_amount")?;
        if min_amount < 0 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "min_amount".into(),
                message: "must be >= 0".into(),
            });
        }

        // Index all entries by vid for prior-period supersession lookup
        let mut by_vid: BTreeMap<VId, &crate::SnapshotEntry> = BTreeMap::new();
        for e in &snapshot.entries {
            by_vid.insert(e.vid, e);
        }

        // A period is a closed boundary when its latest recorded transition
        // put it in SoftClosed, Closed or Locked. Every period is born Future
        // and opened by a recorded transition, so "has a transition" would
        // count a period that is still Open; a reopened period is no
        // boundary either. Transitions are sorted by recorded_at.
        let mut closed_periods: Vec<(String, DateDay)> = Vec::new();
        for (pcode, trs) in &snapshot.transitions {
            let closed = trs.last().is_some_and(|t| {
                matches!(
                    t.to,
                    PeriodState::SoftClosed | PeriodState::Closed | PeriodState::Locked
                )
            });
            if closed && let Some(p) = snapshot.periods.get(pcode) {
                closed_periods.push((pcode.clone(), p.end));
            }
        }
        closed_periods.sort_by(|a, b| a.0.cmp(&b.0));

        let mut postings: Vec<&crate::SnapshotEntry> =
            snapshot.entries.iter().filter(|e| e.posts()).collect();
        postings.sort_by_key(|e| e.vid);
        let population = postings.len() as u64;
        let mut out = Vec::new();

        for e in &postings {
            work.entry()?;
            let eff = e.entry.proposal.effective_date;
            let mut max_leg: Option<(u32, i128)> = None;
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                let mag = amount_magnitude(leg.amount.mantissa, "subsequent event magnitude")?;
                if max_leg.is_none_or(|(u, m)| mag > m || (mag == m && leg.amount.unit.0 < u)) {
                    max_leg = Some((leg.amount.unit.0, mag));
                }
            }
            let Some((unit_id, mag)) = max_leg else {
                continue;
            };
            if mag < min_amount {
                continue;
            }

            let prior_superseded = e
                .entry
                .proposal
                .supersession
                .iter()
                .find_map(|s| by_vid.get(&s.target.vid).copied())
                .filter(|orig| orig.period != e.period);

            let is_subsequent_class = matches!(
                e.entry.proposal.class,
                EntryClass::REVERSAL
                    | EntryClass::REPLACEMENT
                    | EntryClass::RESTATEMENT
                    | EntryClass::PRIOR_PERIOD_ADJUSTMENT
                    | EntryClass::ADJUSTING
            );

            let mut matched_closed_period: Option<(String, u32)> = None;
            if let Some(orig) = prior_superseded {
                let period = snapshot.document_period_of(
                    book,
                    orig.entry.proposal.effective_date,
                    Some(&orig.period),
                )?;
                if let Some(days) = days_after_period_end(eff, period.end)
                    && days <= window_days
                {
                    matched_closed_period = Some((orig.period.clone(), days));
                }
            }
            if matched_closed_period.is_none() && is_subsequent_class {
                for (pcode, pend) in &closed_periods {
                    work.compare(1)?;
                    if *pcode != e.period
                        && let Some(days) = days_after_period_end(eff, *pend)
                        && days <= window_days
                    {
                        matched_closed_period = Some((pcode.clone(), days));
                        break;
                    }
                }
            }

            if let Some((prior_period, days)) = matched_closed_period {
                let mut cites = vec![Cite::Entry(e.vid), Cite::Period(e.period.clone())];
                if snapshot.periods.contains_key(&prior_period) && prior_period != e.period {
                    cites.push(Cite::Period(prior_period.clone()));
                }
                if let Some(orig) = prior_superseded {
                    cites.push(Cite::Entry(orig.vid));
                }
                let scale = crate::unit_scale(book, unit_id)?;
                out.push(finding(
                    Self::ID,
                    Severity::High,
                    Statistic {
                        name: "subsequent_event_amount".into(),
                        value: mag,
                        scale,
                        population,
                    },
                    cites,
                    format!(
                        "subsequent event in period {} ({days} day(s) after prior period {prior_period}) of magnitude {mag}",
                        e.period
                    ),
                ));
            }
        }
        Ok(out)
    }
}

/// `party.master_changes` (plan §11.7, `FA-EVID-L46`): vendor/party master-data
/// changes (`UpdatePartyIdentifiers` schema controls) followed by postings to
/// that party within `window_commits` commits.
pub struct PartyMasterChanges {
    params: Params,
}
procedure_boilerplate!(PartyMasterChanges, "party.master_changes");

struct PartyMasterUpdate {
    entry: VId,
    recorded: u64,
    code: String,
    party: VId,
    value: VId,
}

/// Each alias retains positions in the original `(recorded, entry)` order.
/// A posting only joins updates for its dimension values and commit window;
/// unrelated history never multiplies the number of posting-leg comparisons.
struct PartyMasterIndex {
    by_value: BTreeMap<VId, Vec<(u64, usize)>>,
}

impl PartyMasterIndex {
    fn new(updates: &[PartyMasterUpdate], work: &mut Meter<'_>) -> Result<Self, LanternError> {
        let mut by_value: BTreeMap<VId, Vec<(u64, usize)>> = BTreeMap::new();
        for (index, update) in updates.iter().enumerate() {
            work.compare(1)?;
            by_value
                .entry(update.party)
                .or_default()
                .push((update.recorded, index));
            if update.value != update.party {
                work.compare(1)?;
                by_value
                    .entry(update.value)
                    .or_default()
                    .push((update.recorded, index));
            }
        }
        Ok(Self { by_value })
    }

    fn boundary(
        updates: &[(u64, usize)],
        sequence: u64,
        inclusive: bool,
        work: &mut Meter<'_>,
    ) -> Result<usize, LanternError> {
        let (mut lo, mut hi) = (0, updates.len());
        while lo < hi {
            work.compare(1)?;
            let mid = lo + (hi - lo) / 2;
            if updates[mid].0 < sequence || (inclusive && updates[mid].0 == sequence) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }

    fn matching(
        &self,
        dimensions: &[(u32, VId)],
        recorded: u64,
        window: u32,
        work: &mut Meter<'_>,
    ) -> Result<BTreeSet<usize>, LanternError> {
        let from = recorded.saturating_sub(u64::from(window));
        let mut values = BTreeSet::new();
        let mut selected = BTreeSet::new();
        for &(_, value) in dimensions {
            work.compare(1)?;
            if !values.insert(value) {
                continue;
            }
            let Some(updates) = self.by_value.get(&value) else {
                continue;
            };
            let lo = Self::boundary(updates, from, false, work)?;
            let hi = Self::boundary(updates, recorded, true, work)?;
            for &(_, index) in &updates[lo..hi] {
                work.compare(1)?;
                // A leg may name both the Party and its dimension value (or
                // repeat a value in different dimensions). It still yields
                // exactly one finding per matching update, in update order.
                selected.insert(index);
            }
        }
        Ok(selected)
    }
}

impl Procedure for PartyMasterChanges {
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
        let window_commits = self.params.get_u32("window_commits")?;
        if window_commits == 0 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "window_commits".into(),
                message: "must be >= 1".into(),
            });
        }

        // Collect all UpdatePartyIdentifiers schema controls
        let mut updates = Vec::new();
        for e in &snapshot.entries {
            work.entry()?;
            if let Some(ControlPayload::SchemaChange {
                kind: SCHEMA_CHANGE_UPDATE_PARTY_IDENTIFIERS,
                canonical_bytes,
            }) = &e.entry.proposal.control
                && let Ok(upd) = PartyIdentifierUpdate::decode(canonical_bytes)
            {
                let pvid = upd.party_vid;
                let (pval_vid, code) = snapshot.rea.parties.get(&pvid).map_or_else(
                    || (pvid, format!("{:032x}", pvid.0)),
                    |p| (p.dimension_value_vid, p.code.clone()),
                );
                updates.push(PartyMasterUpdate {
                    entry: e.vid,
                    recorded: e.recorded_at.0,
                    code,
                    party: pvid,
                    value: pval_vid,
                });
            }
        }
        updates.sort_by_key(|update| (update.recorded, update.entry));

        if updates.is_empty() {
            return Ok(Vec::new());
        }
        let mut live = snapshot.live_postings()?;
        live.sort_by_key(|e| (e.recorded_at, e.vid));
        let population = live.len() as u64;
        let index = PartyMasterIndex::new(&updates, work)?;
        let mut out = Vec::new();

        for e in &live {
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                for position in
                    index.matching(&leg.dimension_set, e.recorded_at.0, window_commits, work)?
                {
                    work.compare(1)?;
                    let update = &updates[position];
                    let dist = e.recorded_at.0 - update.recorded;
                    let mut cites = vec![Cite::Entry(e.vid), Cite::Entry(update.entry)];
                    if snapshot.rea.parties.contains_key(&update.party) {
                        cites.push(Cite::Principal(update.party));
                    }
                    out.push(finding(
                        Self::ID,
                        Severity::High,
                        Statistic::count("commits_after_master_change", dist, population),
                        cites,
                        format!(
                            "posting to party {} recorded {dist} commit(s) after party identifier change",
                            update.code
                        ),
                    ));
                }
            }
        }
        Ok(out)
    }
}

/// Structured diagnostic summary for a `payroll.ghost` v3 run (bead fa-r8zg.41):
/// groups formed, payment vs accrual separation, tested vs untested signals,
/// findings by signal name, and suppressed near misses with reasons.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PayrollGhostDetail {
    pub payments_extracted: u64,
    pub accrual_entries_excluded: u64,
    pub same_day_groups_formed: u64,
    pub period_groups_formed: u64,
    pub findings_by_signal: BTreeMap<String, u64>,
    pub tested_signals: Vec<String>,
    pub untested_signals: Vec<(String, String)>,
    pub suppressed_near_misses: BTreeMap<String, u64>,
}

/// `payroll.ghost` (plan §11.7, `FA-EVID-L47`, `calibration = "uncalibrated"`):
/// ghost-employee and anomalous payroll detector.
///
/// Version 3 (fa-r8zg.41) inspects each employee payment leg on disbursement
/// entries (entries crediting cash or settling a payroll liability on accounts
/// holding the `payroll` role; pure accrual entries do not add a payment),
/// groups by payee, unit and amount, emits separate statistics for each ghost
/// and hygiene signal with human-readable grouped amounts, and records signals
/// without backing book facts as not tested rather than clean.
///
/// Version 2 is superseded (it grouped entries by period/unit/amount without
/// party, read only the largest leg and lowest party per entry, counted
/// accruals beside payments, and scored weekends and self-approval as High)
/// and remains explicitly retained for certificate replay.
/// Version 1 guessed payroll from account codes and names and from "payroll"
/// in an external id's system name (fa-kxc4).
pub struct PayrollGhost {
    params: Params,
    version: u16,
}
procedure_boilerplate!(PayrollGhost, "payroll.ghost", 3);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PayrollPayee {
    Party(VId),
    Unregistered(VId),
}

fn is_bank_or_tax_identifier_key(key_lower: &str) -> bool {
    key_lower.contains("bank")
        || key_lower.contains("iban")
        || key_lower.contains("deposit")
        || key_lower.contains("routing")
        || key_lower.contains("tax")
        || key_lower.contains("ssn")
        || key_lower.contains("tin")
        || key_lower == "ein"
}

fn is_end_date_key(key_lower: &str) -> bool {
    matches!(
        key_lower,
        "end_date"
            | "termination_date"
            | "terminated_on"
            | "employment_end_date"
            | "separation_date"
    )
}

fn is_rehire_date_key(key_lower: &str) -> bool {
    matches!(
        key_lower,
        "rehire_date" | "rehired_on" | "rehire_start_date" | "employment_rehire_date"
    )
}

fn format_grouped_unit_amount(
    book: &BookContext,
    unit_id: u32,
    mantissa: i128,
) -> Result<(String, u8), LanternError> {
    let unit = book
        .units
        .get(fa_money::UnitId(unit_id))
        .ok_or_else(|| KernelError::Corrupt("a leg names an unregistered unit".into()))?;
    let abs = mantissa.unsigned_abs().to_string();
    let scale = usize::from(unit.scale);
    let (whole_str, frac_str) = if scale == 0 {
        (abs, String::new())
    } else if scale >= abs.len() {
        let mut frac = String::with_capacity(scale);
        for _ in 0..scale.saturating_sub(abs.len()) {
            frac.push('0');
        }
        frac.push_str(&abs);
        ("0".to_string(), frac)
    } else {
        let split = abs.len().saturating_sub(scale);
        (abs[..split].to_string(), abs[split..].to_string())
    };
    let len = whole_str.len();
    let mut grouped = String::with_capacity(len.saturating_add(len / 3));
    for (idx, ch) in whole_str.chars().enumerate() {
        let rem = len.saturating_sub(idx);
        if idx > 0 && rem.is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(ch);
    }
    let sign = if mantissa < 0 { "-" } else { "" };
    let rendered = if frac_str.is_empty() {
        format!("{sign}{grouped} {}", unit.code)
    } else {
        format!("{sign}{grouped}.{frac_str} {}", unit.code)
    };
    Ok((rendered, unit.scale))
}

fn short_vid_link(vid: VId) -> String {
    format!("{:016x}", vid.0)
}

fn payee_label(snapshot: &Snapshot, payee: PayrollPayee) -> String {
    match payee {
        PayrollPayee::Party(pvid) => snapshot
            .rea
            .parties
            .get(&pvid)
            .map_or_else(|| format!("party:{:016x}", pvid.0), |p| p.code.clone()),
        PayrollPayee::Unregistered(dvid) => format!("unregistered-party:{:016x}", dvid.0),
    }
}

fn push_payroll_cites(
    entries: &BTreeSet<VId>,
    principals: &BTreeSet<VId>,
    snapshot: &Snapshot,
) -> Vec<Cite> {
    let mut cites: Vec<Cite> = entries.iter().copied().map(Cite::Entry).collect();
    for &pvid in principals {
        if snapshot.rea.parties.contains_key(&pvid) {
            cites.push(Cite::Principal(pvid));
        }
    }
    cites.truncate(MAX_CITES);
    cites
}

impl PayrollGhost {
    fn run_v2(
        &self,
        snapshot: &Snapshot,
        book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        // Identify parties that share an opened identifier (e.g. bank_account, tax_id)
        let mut id_to_parties: BTreeMap<(String, String), BTreeSet<VId>> = BTreeMap::new();
        let mut pval_to_party: BTreeMap<VId, VId> = BTreeMap::new();
        for p in snapshot.rea.parties.values() {
            pval_to_party.insert(p.dimension_value_vid, p.vid);
            pval_to_party.insert(p.vid, p.vid);
            for (k, v) in &p.identifiers {
                if let Ok(val) = v.open(&book.seal_key, 256) {
                    let norm = val.trim().to_ascii_uppercase();
                    if !norm.is_empty() {
                        id_to_parties
                            .entry((k.to_ascii_lowercase(), norm))
                            .or_default()
                            .insert(p.vid);
                    }
                }
            }
        }
        let shared_id_parties: BTreeSet<VId> = id_to_parties
            .values()
            .filter(|set| set.len() >= 2)
            .flat_map(|set| set.iter().copied())
            .collect();

        let mut live = snapshot.live_postings()?;
        live.sort_by_key(|e| e.vid);

        #[derive(Clone)]
        struct PayrollEntryInfo {
            vid: VId,
            period: String,
            date: DateDay,
            unit_id: u32,
            mag: i128,
            party: Option<VId>,
            weekend_or_self_approved: bool,
        }

        let payroll_accounts = snapshot.role_population(Self::ID)?;
        let mut payroll_entries: Vec<PayrollEntryInfo> = Vec::new();
        for e in &live {
            work.entry()?;
            let mut is_payroll = false;
            let mut max_leg: Option<(u32, i128)> = None;
            let mut party: Option<VId> = None;
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                if payroll_accounts.contains(&leg.account_ref) {
                    is_payroll = true;
                }
                let mag = amount_magnitude(leg.amount.mantissa, "payroll leg magnitude")?;
                if max_leg.is_none_or(|(u, m)| mag > m || (mag == m && leg.amount.unit.0 < u)) {
                    max_leg = Some((leg.amount.unit.0, mag));
                }
                for &(_, d) in &leg.dimension_set {
                    if let Some(&found) = pval_to_party.get(&d) {
                        party = Some(party.map_or(found, |prev| prev.min(found)));
                    }
                }
            }
            if !is_payroll {
                continue;
            }
            let Some((unit_id, mag)) = max_leg else {
                continue;
            };
            let eff = e.entry.proposal.effective_date;
            let is_weekend = matches!(eff.weekday(), Weekday::Saturday | Weekday::Sunday);
            let is_self_app = e
                .approvals
                .iter()
                .any(|(_, p)| *p == e.entry.proposal.principal_ref);
            payroll_entries.push(PayrollEntryInfo {
                vid: e.vid,
                period: e.period.clone(),
                date: eff,
                unit_id,
                mag,
                party,
                weekend_or_self_approved: is_weekend || is_self_app,
            });
        }

        let population = u64::try_from(payroll_entries.len()).unwrap_or(u64::MAX);
        if payroll_entries.is_empty() {
            return Ok(Vec::new());
        }

        // Group by (period, unit_id, mag) to find duplicate net-pay runs
        let mut by_amount: BTreeMap<(String, u32, i128), Vec<&PayrollEntryInfo>> = BTreeMap::new();
        for pe in &payroll_entries {
            by_amount
                .entry((pe.period.clone(), pe.unit_id, pe.mag))
                .or_default()
                .push(pe);
        }

        let mut flagged: BTreeSet<VId> = BTreeSet::new();
        let mut out = Vec::new();

        for ((period, unit_id, mag), group) in &by_amount {
            work.compare(1)?;
            if group.len() >= 2 {
                let mut cites: Vec<Cite> = group.iter().map(|pe| Cite::Entry(pe.vid)).collect();
                let mut principals: BTreeSet<VId> = BTreeSet::new();
                for pe in group {
                    flagged.insert(pe.vid);
                    if let Some(pvid) = pe.party
                        && snapshot.rea.parties.contains_key(&pvid)
                    {
                        principals.insert(pvid);
                    }
                }
                cites.extend(principals.into_iter().map(Cite::Principal));
                cites.truncate(MAX_CITES);
                let scale = crate::unit_scale(book, *unit_id)?;
                out.push(finding(
                    Self::ID,
                    Severity::High,
                    Statistic {
                        name: "duplicate_payroll_amount".into(),
                        value: *mag,
                        scale,
                        population,
                    },
                    cites,
                    format!(
                        "{} payroll postings in period {period} share identical net pay {mag} in unit {unit_id}",
                        group.len()
                    ),
                ));
            }
        }

        for pe in &payroll_entries {
            work.compare(1)?;
            let has_shared_id = pe.party.is_some_and(|p| shared_id_parties.contains(&p));
            if (has_shared_id || pe.weekend_or_self_approved) && flagged.insert(pe.vid) {
                let mut cites = vec![Cite::Entry(pe.vid)];
                if let Some(pvid) = pe.party
                    && snapshot.rea.parties.contains_key(&pvid)
                {
                    cites.push(Cite::Principal(pvid));
                }
                let scale = crate::unit_scale(book, pe.unit_id)?;
                out.push(finding(
                    Self::ID,
                    Severity::High,
                    Statistic {
                        name: "anomalous_payroll_amount".into(),
                        value: pe.mag,
                        scale,
                        population,
                    },
                    cites,
                    format!(
                        "anomalous payroll disbursement on {:?} of {} in unit {} (shared identifier={}, offcycle_or_self_approved={})",
                        pe.date, pe.mag, pe.unit_id, has_shared_id, pe.weekend_or_self_approved
                    ),
                ));
            }
        }

        for f in &mut out {
            f.version = 2;
        }
        Ok(out)
    }

    fn run_v3(
        &self,
        snapshot: &Snapshot,
        book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<(Vec<Finding>, PayrollGhostDetail), LanternError> {
        let payroll_accounts = snapshot.role_population(Self::ID)?;
        // Consulted, not a population: a bank overdraft is a Liability that
        // holds the `cash` role, and money paid from it is a payment too. A
        // book without that role still has its asset accounts.
        let cash_accounts = snapshot.roles.accounts_with("cash");

        let mut pval_to_party: BTreeMap<VId, VId> = BTreeMap::new();
        let mut bank_or_tax_groups: BTreeMap<(String, String), BTreeSet<VId>> = BTreeMap::new();
        let mut employee_end_dates: BTreeMap<VId, DateDay> = BTreeMap::new();
        let mut employee_rehire_dates: BTreeMap<VId, DateDay> = BTreeMap::new();

        for p in snapshot.rea.parties.values() {
            pval_to_party.insert(p.dimension_value_vid, p.vid);
            pval_to_party.insert(p.vid, p.vid);
            for (k, v) in &p.identifiers {
                let key_lower = k.trim().to_ascii_lowercase();
                let Ok(opened) = v.open(&book.seal_key, 256) else {
                    continue;
                };
                let trimmed = opened.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if is_bank_or_tax_identifier_key(&key_lower) {
                    bank_or_tax_groups
                        .entry((key_lower.clone(), trimmed.to_ascii_uppercase()))
                        .or_default()
                        .insert(p.vid);
                }
                if is_end_date_key(&key_lower)
                    && let Ok(day) = DateDay::parse(trimmed)
                {
                    employee_end_dates
                        .entry(p.vid)
                        .and_modify(|existing| {
                            if day > *existing {
                                *existing = day;
                            }
                        })
                        .or_insert(day);
                }
                if is_rehire_date_key(&key_lower)
                    && let Ok(day) = DateDay::parse(trimmed)
                {
                    employee_rehire_dates
                        .entry(p.vid)
                        .and_modify(|existing| {
                            if day > *existing {
                                *existing = day;
                            }
                        })
                        .or_insert(day);
                }
            }
        }

        let has_bank_or_tax_facts = !bank_or_tax_groups.is_empty();
        let has_end_date_facts = !employee_end_dates.is_empty();

        // Map each party to the shared bank/tax keys and peers sharing them.
        let mut shared_id_peers: BTreeMap<VId, (BTreeSet<String>, BTreeSet<VId>)> = BTreeMap::new();
        for ((key, _val), parties) in &bank_or_tax_groups {
            if parties.len() >= 2 {
                for &pvid in parties {
                    let entry = shared_id_peers.entry(pvid).or_default();
                    entry.0.insert(key.clone());
                    for &other in parties {
                        if other != pvid {
                            entry.1.insert(other);
                        }
                    }
                }
            }
        }

        let mut live = snapshot.live_postings()?;
        live.sort_by_key(|e| e.vid);

        #[derive(Clone, Debug)]
        struct PayrollPayment {
            entry_vid: VId,
            period: String,
            date: DateDay,
            payee: Option<PayrollPayee>,
            unit_id: u32,
            mag: i128,
        }

        let mut detail = PayrollGhostDetail::default();
        let mut payments: Vec<PayrollPayment> = Vec::new();
        let mut weekend_entries: BTreeMap<VId, (DateDay, BTreeSet<VId>)> = BTreeMap::new();
        let mut self_approved_entries: BTreeMap<VId, (VId, BTreeSet<VId>)> = BTreeMap::new();
        let mut payment_entry_count = 0u64;

        for e in &live {
            work.entry()?;
            let mut touches_payroll = false;
            let mut cash_credits: Vec<(Option<PayrollPayee>, u32, i128)> = Vec::new();
            let mut liab_settlements: Vec<(Option<PayrollPayee>, u32, i128)> = Vec::new();
            let mut payroll_exp_debits: Vec<(Option<PayrollPayee>, u32, i128)> = Vec::new();
            let mut other_payroll_debits: Vec<(Option<PayrollPayee>, u32, i128)> = Vec::new();

            for leg in &e.entry.proposal.legs {
                work.leg()?;
                let is_payroll_acct = payroll_accounts.contains(&leg.account_ref);
                if is_payroll_acct {
                    touches_payroll = true;
                }
                let acct_type = snapshot
                    .accounts
                    .get(&leg.account_ref)
                    .map(|a| AccountType(a.account_type));
                let mag = amount_magnitude(leg.amount.mantissa, "payroll leg magnitude")?;
                let mut leg_payee: Option<PayrollPayee> = None;
                for &(dim_kind, dim_val) in &leg.dimension_set {
                    if dim_kind == PARTY_DIMENSION {
                        let cand = pval_to_party
                            .get(&dim_val)
                            .copied()
                            .map_or(PayrollPayee::Unregistered(dim_val), PayrollPayee::Party);
                        leg_payee = Some(leg_payee.map_or(cand, |prev| prev.min(cand)));
                    } else if let Some(&found) = pval_to_party.get(&dim_val) {
                        let cand = PayrollPayee::Party(found);
                        leg_payee = Some(leg_payee.map_or(cand, |prev| prev.min(cand)));
                    }
                }
                let is_cash_credit = leg.side == Side::Credit
                    && (cash_accounts.contains(&leg.account_ref)
                        || acct_type == Some(AccountType::ASSET));
                let is_liab_settlement =
                    leg.side == Side::Debit && acct_type == Some(AccountType::LIABILITY);
                let is_payroll_exp_debit = leg.side == Side::Debit
                    && is_payroll_acct
                    && acct_type == Some(AccountType::EXPENSE);
                let is_other_payroll_debit = leg.side == Side::Debit && is_payroll_acct;

                if is_cash_credit {
                    cash_credits.push((leg_payee, leg.amount.unit.0, mag));
                }
                if is_liab_settlement {
                    liab_settlements.push((leg_payee, leg.amount.unit.0, mag));
                }
                if is_payroll_exp_debit {
                    payroll_exp_debits.push((leg_payee, leg.amount.unit.0, mag));
                } else if is_other_payroll_debit {
                    other_payroll_debits.push((leg_payee, leg.amount.unit.0, mag));
                }
            }

            if !touches_payroll {
                continue;
            }
            let is_payment_entry = !cash_credits.is_empty() || !liab_settlements.is_empty();
            if !is_payment_entry {
                detail.accrual_entries_excluded = detail.accrual_entries_excluded.saturating_add(1);
                *detail
                    .suppressed_near_misses
                    .entry("accrual_entry_not_payment".into())
                    .or_insert(0) += 1;
                continue;
            }

            payment_entry_count = payment_entry_count.saturating_add(1);

            let pick_named = |legs: &[(Option<PayrollPayee>, u32, i128)]| {
                legs.iter()
                    .copied()
                    .filter(|(p, _, _)| p.is_some())
                    .collect::<Vec<_>>()
            };
            let mut selected = pick_named(&cash_credits);
            if selected.is_empty() {
                selected = pick_named(&liab_settlements);
            }
            if selected.is_empty() {
                selected = pick_named(&payroll_exp_debits);
            }
            if selected.is_empty() {
                selected = pick_named(&other_payroll_debits);
            }
            if selected.is_empty() {
                selected = if !cash_credits.is_empty() {
                    cash_credits
                } else {
                    liab_settlements
                };
            }
            // Canonical order independent of the entry's leg ordering.
            selected.sort_unstable();

            let eff = e.entry.proposal.effective_date;
            let mut entry_parties: BTreeSet<VId> = BTreeSet::new();
            for (payee, unit_id, mag) in selected {
                if let Some(PayrollPayee::Party(pvid)) = payee {
                    entry_parties.insert(pvid);
                }
                payments.push(PayrollPayment {
                    entry_vid: e.vid,
                    period: e.period.clone(),
                    date: eff,
                    payee,
                    unit_id,
                    mag,
                });
            }

            if matches!(eff.weekday(), Weekday::Saturday | Weekday::Sunday) {
                weekend_entries.insert(e.vid, (eff, entry_parties.clone()));
            }
            if e.approvals
                .iter()
                .any(|(_, approver)| *approver == e.entry.proposal.principal_ref)
            {
                self_approved_entries
                    .insert(e.vid, (e.entry.proposal.principal_ref, entry_parties));
            }
        }

        detail.payments_extracted = u64::try_from(payments.len()).unwrap_or(u64::MAX);
        let has_named_payments = payments.iter().any(|p| p.payee.is_some());

        if has_named_payments {
            detail
                .tested_signals
                .push("duplicate_same_day_payroll_payment".into());
            detail
                .tested_signals
                .push("repeat_period_payroll_payment".into());
            detail
                .tested_signals
                .push("payee_without_employee_record".into());
        } else {
            for sig in [
                "duplicate_same_day_payroll_payment",
                "repeat_period_payroll_payment",
                "payee_without_employee_record",
            ] {
                detail
                    .untested_signals
                    .push((sig.into(), "no payroll payment leg named a party".into()));
            }
        }
        if has_bank_or_tax_facts && has_named_payments {
            detail
                .tested_signals
                .push("shared_payroll_identifier".into());
        } else if !has_bank_or_tax_facts {
            detail.untested_signals.push((
                "shared_payroll_identifier".into(),
                "no party carries a bank_account or tax_id identifier".into(),
            ));
        } else {
            detail.untested_signals.push((
                "shared_payroll_identifier".into(),
                "no payroll payment leg named a party".into(),
            ));
        }
        if has_end_date_facts && has_named_payments {
            detail.tested_signals.push("payment_after_end_date".into());
        } else if !has_end_date_facts {
            detail.untested_signals.push((
                "payment_after_end_date".into(),
                "no party carries an end_date or termination_date identifier".into(),
            ));
        } else {
            detail.untested_signals.push((
                "payment_after_end_date".into(),
                "no payroll payment leg named a party".into(),
            ));
        }
        if payment_entry_count > 0 {
            detail.tested_signals.push("weekend_payroll_count".into());
            detail
                .tested_signals
                .push("self_approved_payroll_count".into());
        } else {
            detail.untested_signals.push((
                "weekend_payroll_count".into(),
                "no payroll disbursement entries in snapshot".into(),
            ));
            detail.untested_signals.push((
                "self_approved_payroll_count".into(),
                "no payroll disbursement entries in snapshot".into(),
            ));
        }

        let population = detail.payments_extracted;
        if payments.is_empty() {
            return Ok((Vec::new(), detail));
        }

        let mut out: Vec<Finding> = Vec::new();
        let mut record_finding = |f: Finding, detail: &mut PayrollGhostDetail| {
            *detail
                .findings_by_signal
                .entry(f.statistic.name.clone())
                .or_insert(0) += 1;
            out.push(f);
        };

        // 1. Same-day duplicate payments to the same payee (High) + track
        //    distinct-employee equal-salary near misses.
        let mut by_payee_day: BTreeMap<(PayrollPayee, DateDay, u32, i128), Vec<&PayrollPayment>> =
            BTreeMap::new();
        let mut equal_salary_day: BTreeMap<(DateDay, u32, i128), BTreeSet<PayrollPayee>> =
            BTreeMap::new();
        let mut by_payee_period: BTreeMap<(String, PayrollPayee, u32, i128), Vec<&PayrollPayment>> =
            BTreeMap::new();
        let mut payments_by_party_unit: BTreeMap<(VId, u32), Vec<&PayrollPayment>> =
            BTreeMap::new();
        let mut non_employee_by_payee_unit: BTreeMap<(PayrollPayee, u32), Vec<&PayrollPayment>> =
            BTreeMap::new();
        let mut after_end_by_party_unit: BTreeMap<(VId, u32), (DateDay, Vec<&PayrollPayment>)> =
            BTreeMap::new();

        for payment in &payments {
            let Some(payee) = payment.payee else {
                continue;
            };
            by_payee_day
                .entry((payee, payment.date, payment.unit_id, payment.mag))
                .or_default()
                .push(payment);
            equal_salary_day
                .entry((payment.date, payment.unit_id, payment.mag))
                .or_default()
                .insert(payee);
            by_payee_period
                .entry((payment.period.clone(), payee, payment.unit_id, payment.mag))
                .or_default()
                .push(payment);
            match payee {
                PayrollPayee::Party(pvid) => {
                    payments_by_party_unit
                        .entry((pvid, payment.unit_id))
                        .or_default()
                        .push(payment);
                    let is_employee = snapshot
                        .rea
                        .parties
                        .get(&pvid)
                        .is_some_and(|p| p.kind == PartyKind::Employee);
                    if !is_employee {
                        non_employee_by_payee_unit
                            .entry((payee, payment.unit_id))
                            .or_default()
                            .push(payment);
                    }
                    if let Some(&end_date) = employee_end_dates.get(&pvid)
                        && payment.date > end_date
                    {
                        let rehired = employee_rehire_dates
                            .get(&pvid)
                            .is_some_and(|&r| r >= end_date && payment.date >= r);
                        if rehired {
                            *detail
                                .suppressed_near_misses
                                .entry("rehired_employee_payment".into())
                                .or_insert(0) += 1;
                        } else {
                            after_end_by_party_unit
                                .entry((pvid, payment.unit_id))
                                .or_insert_with(|| (end_date, Vec::new()))
                                .1
                                .push(payment);
                        }
                    }
                }
                PayrollPayee::Unregistered(_) => {
                    non_employee_by_payee_unit
                        .entry((payee, payment.unit_id))
                        .or_default()
                        .push(payment);
                }
            }
        }

        detail.same_day_groups_formed = u64::try_from(by_payee_day.len()).unwrap_or(u64::MAX);
        detail.period_groups_formed = u64::try_from(by_payee_period.len()).unwrap_or(u64::MAX);

        for payees in equal_salary_day.values() {
            if payees.len() >= 2 {
                *detail
                    .suppressed_near_misses
                    .entry("equal_salary_distinct_employees".into())
                    .or_insert(0) += 1;
            }
        }

        for ((payee, date, unit_id, mag), group) in &by_payee_day {
            work.compare(1)?;
            if group.len() < 2 {
                continue;
            }
            let entries: BTreeSet<VId> = group.iter().map(|p| p.entry_vid).collect();
            let mut principals = BTreeSet::new();
            if let PayrollPayee::Party(pvid) = *payee {
                principals.insert(pvid);
            }
            let cites = push_payroll_cites(&entries, &principals, snapshot);
            let (amount_str, scale) = format_grouped_unit_amount(book, *unit_id, *mag)?;
            let entry_links: Vec<String> = entries.iter().copied().map(short_vid_link).collect();
            let entry_list = crate::bounded_list(&entry_links, ", ", 320);
            let label = payee_label(snapshot, *payee);
            record_finding(
                finding(
                    Self::ID,
                    Severity::High,
                    Statistic {
                        name: "duplicate_same_day_payroll_payment".into(),
                        value: *mag,
                        scale,
                        population,
                    },
                    cites,
                    format!(
                        "{} payroll payments of {amount_str} to {label} on {} (entries {entry_list}); verify whether a duplicate payment or separate pay run occurred",
                        group.len(),
                        date.render()
                    ),
                ),
                &mut detail,
            );
        }

        // 2. Same-period repeat payments on different dates (Low: normal for semi-monthly/biweekly pay).
        for ((period, payee, unit_id, mag), group) in &by_payee_period {
            work.compare(1)?;
            let distinct_dates: BTreeSet<DateDay> = group.iter().map(|p| p.date).collect();
            if distinct_dates.len() < 2 {
                continue;
            }
            let entries: BTreeSet<VId> = group.iter().map(|p| p.entry_vid).collect();
            let mut principals = BTreeSet::new();
            if let PayrollPayee::Party(pvid) = *payee {
                principals.insert(pvid);
            }
            let cites = push_payroll_cites(&entries, &principals, snapshot);
            let (amount_str, scale) = format_grouped_unit_amount(book, *unit_id, *mag)?;
            let entry_links: Vec<String> = entries.iter().copied().map(short_vid_link).collect();
            let entry_list = crate::bounded_list(&entry_links, ", ", 320);
            let label = payee_label(snapshot, *payee);
            record_finding(
                finding(
                    Self::ID,
                    Severity::Low,
                    Statistic {
                        name: "repeat_period_payroll_payment".into(),
                        value: *mag,
                        scale,
                        population,
                    },
                    cites,
                    format!(
                        "{} payroll payments of {amount_str} to {label} across {} dates in period {period} (consistent with semi-monthly or biweekly pay; entries {entry_list})",
                        group.len(),
                        distinct_dates.len()
                    ),
                ),
                &mut detail,
            );
        }

        // 3. Shared bank account or tax identifier across distinct parties (High).
        for ((pvid, unit_id), group) in &payments_by_party_unit {
            work.compare(1)?;
            let Some((keys, peers)) = shared_id_peers.get(pvid) else {
                continue;
            };
            let mut total = 0i128;
            let mut entries = BTreeSet::new();
            for p in group {
                total = amount_sum(total, p.mag, "shared payroll identifier total")?;
                entries.insert(p.entry_vid);
            }
            let mut principals = BTreeSet::new();
            principals.insert(*pvid);
            principals.extend(peers.iter().copied());
            let cites = push_payroll_cites(&entries, &principals, snapshot);
            let (amount_str, scale) = format_grouped_unit_amount(book, *unit_id, total)?;
            let key_items: Vec<String> = keys.iter().cloned().collect();
            let keys_str = crate::bounded_list(&key_items, ", ", 128);
            let peer_codes: Vec<String> = peers
                .iter()
                .map(|&peer| payee_label(snapshot, PayrollPayee::Party(peer)))
                .collect();
            let peers_str = crate::bounded_list(&peer_codes, ", ", 200);
            let entry_links: Vec<String> = entries.iter().copied().map(short_vid_link).collect();
            let entry_list = crate::bounded_list(&entry_links, ", ", 240);
            let code = payee_label(snapshot, PayrollPayee::Party(*pvid));
            record_finding(
                finding(
                    Self::ID,
                    Severity::High,
                    Statistic {
                        name: "shared_payroll_identifier".into(),
                        value: total,
                        scale,
                        population,
                    },
                    cites,
                    format!(
                        "payee {code} shares {keys_str} with {peers_str}; payroll payments total {amount_str} (entries {entry_list})"
                    ),
                ),
                &mut detail,
            );
        }

        // 4. Payee without an Employee master record (High).
        for ((payee, unit_id), group) in &non_employee_by_payee_unit {
            work.compare(1)?;
            let mut total = 0i128;
            let mut entries = BTreeSet::new();
            for p in group {
                total = amount_sum(total, p.mag, "non-employee payroll total")?;
                entries.insert(p.entry_vid);
            }
            let mut principals = BTreeSet::new();
            if let PayrollPayee::Party(pvid) = *payee {
                principals.insert(pvid);
            }
            let cites = push_payroll_cites(&entries, &principals, snapshot);
            let (amount_str, scale) = format_grouped_unit_amount(book, *unit_id, total)?;
            let entry_links: Vec<String> = entries.iter().copied().map(short_vid_link).collect();
            let entry_list = crate::bounded_list(&entry_links, ", ", 280);
            let label = payee_label(snapshot, *payee);
            let narrative = match payee {
                PayrollPayee::Party(pvid) => {
                    if let Some(row) = snapshot.rea.parties.get(pvid) {
                        format!(
                            "payroll payee {label} is registered as {}, not Employee; payments total {amount_str} (entries {entry_list})",
                            row.kind.name()
                        )
                    } else {
                        format!(
                            "payroll payee {label} has no Employee master record; payments total {amount_str} (entries {entry_list})"
                        )
                    }
                }
                PayrollPayee::Unregistered(_) => format!(
                    "payroll payee {label} has no Employee master record; payments total {amount_str} (entries {entry_list})"
                ),
            };
            record_finding(
                finding(
                    Self::ID,
                    Severity::High,
                    Statistic {
                        name: "payee_without_employee_record".into(),
                        value: total,
                        scale,
                        population,
                    },
                    cites,
                    narrative,
                ),
                &mut detail,
            );
        }

        // 5. Payee paid after their recorded end date without an active rehire (High).
        for ((pvid, unit_id), (end_date, group)) in &after_end_by_party_unit {
            work.compare(1)?;
            let mut total = 0i128;
            let mut entries = BTreeSet::new();
            let mut dates = BTreeSet::new();
            for p in group {
                total = amount_sum(total, p.mag, "post-termination payroll total")?;
                entries.insert(p.entry_vid);
                dates.insert(p.date.render());
            }
            let mut principals = BTreeSet::new();
            principals.insert(*pvid);
            let cites = push_payroll_cites(&entries, &principals, snapshot);
            let (amount_str, scale) = format_grouped_unit_amount(book, *unit_id, total)?;
            let date_items: Vec<String> = dates.into_iter().collect();
            let dates_str = crate::bounded_list(&date_items, ", ", 160);
            let entry_links: Vec<String> = entries.iter().copied().map(short_vid_link).collect();
            let entry_list = crate::bounded_list(&entry_links, ", ", 240);
            let code = payee_label(snapshot, PayrollPayee::Party(*pvid));
            record_finding(
                finding(
                    Self::ID,
                    Severity::High,
                    Statistic {
                        name: "payment_after_end_date".into(),
                        value: total,
                        scale,
                        population,
                    },
                    cites,
                    format!(
                        "employee {code} paid {amount_str} on {dates_str} after recorded end_date {} (entries {entry_list})",
                        end_date.render()
                    ),
                ),
                &mut detail,
            );
        }

        // 6. Weekend pay dates — separate Low hygiene count (never ghost-employee evidence).
        if !weekend_entries.is_empty() {
            work.compare(1)?;
            let count = u64::try_from(weekend_entries.len()).unwrap_or(u64::MAX);
            let entries: BTreeSet<VId> = weekend_entries.keys().copied().collect();
            let mut principals = BTreeSet::new();
            let mut dates = BTreeSet::new();
            for (d, ps) in weekend_entries.values() {
                dates.insert(d.render());
                principals.extend(ps.iter().copied());
            }
            let cites = push_payroll_cites(&entries, &principals, snapshot);
            let date_items: Vec<String> = dates.into_iter().collect();
            let dates_str = crate::bounded_list(&date_items, ", ", 180);
            let entry_links: Vec<String> = entries.iter().copied().map(short_vid_link).collect();
            let entry_list = crate::bounded_list(&entry_links, ", ", 240);
            record_finding(
                finding(
                    Self::ID,
                    Severity::Low,
                    Statistic::count("weekend_payroll_count", count, population),
                    cites,
                    format!(
                        "{count} payroll payment entry(ies) dated on a weekend ({dates_str}; entries {entry_list}); weekend pay dates alone are not evidence of a ghost employee (see jet.weekend / jet.weekend_holiday)"
                    ),
                ),
                &mut detail,
            );
        }

        // 7. Self-approved payroll entries — separate Low SoD hygiene count.
        if !self_approved_entries.is_empty() {
            work.compare(1)?;
            let count = u64::try_from(self_approved_entries.len()).unwrap_or(u64::MAX);
            let entries: BTreeSet<VId> = self_approved_entries.keys().copied().collect();
            let mut principals = BTreeSet::new();
            for (approver, ps) in self_approved_entries.values() {
                principals.insert(*approver);
                principals.extend(ps.iter().copied());
            }
            let cites = push_payroll_cites(&entries, &principals, snapshot);
            let entry_links: Vec<String> = entries.iter().copied().map(short_vid_link).collect();
            let entry_list = crate::bounded_list(&entry_links, ", ", 280);
            record_finding(
                finding(
                    Self::ID,
                    Severity::Low,
                    Statistic::count("self_approved_payroll_count", count, population),
                    cites,
                    format!(
                        "{count} payroll payment entry(ies) approved by their own preparer (entries {entry_list}); self-approval is a segregation-of-duties control signal, not ghost-employee evidence (see jet.self_approved)"
                    ),
                ),
                &mut detail,
            );
        }

        for f in &mut out {
            f.version = self.version;
        }
        Ok((out, detail))
    }
}

impl Procedure for PayrollGhost {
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
        if self.version == 2 {
            self.run_v2(snapshot, book, work)
        } else {
            self.run_v3(snapshot, book, work)
                .map(|(findings, _)| findings)
        }
    }
    fn run_detailed(
        &self,
        snapshot: &Snapshot,
        book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<(Vec<Finding>, ProcedureDetail), LanternError> {
        if self.version == 2 {
            Ok((self.run_v2(snapshot, book, work)?, ProcedureDetail::None))
        } else {
            let (findings, detail) = self.run_v3(snapshot, book, work)?;
            Ok((findings, ProcedureDetail::PayrollGhost(detail)))
        }
    }
}

/// `expense.capitalization` (plan §11.7, `FA-EVID-L48`, `calibration = "planted"`):
/// improper expense capitalization detector (WorldCom motif). Flags entries that
/// debit an account holding the `fixed_asset` role while crediting an Expense
/// account or a liability holding the `accrued_expense` role. Version 2
/// selects by role; version 1 guessed from code and name tokens (fa-kxc4).
pub struct ExpenseCapitalization {
    params: Params,
}
procedure_boilerplate!(ExpenseCapitalization, "expense.capitalization");

impl Procedure for ExpenseCapitalization {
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
        // A fixed asset debited against an operating cost credited: an
        // Expense account, or a liability holding the accrued_expense role.
        let fixed_assets = snapshot.required_role(Self::ID, "fixed_asset")?;
        let accrued = snapshot.role_accounts(Self::ID, "accrued_expense")?;
        let mut live = snapshot.live_postings()?;
        live.sort_by_key(|e| e.vid);
        let population = live.len() as u64;
        let mut out = Vec::new();

        for e in &live {
            work.entry()?;
            let mut capex_debits: Vec<(VId, u32, i128)> = Vec::new();
            let mut cost_credits: Vec<VId> = Vec::new();
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                let Some(acct) = snapshot.accounts.get(&leg.account_ref) else {
                    continue;
                };
                let operating_cost = AccountType(acct.account_type) == AccountType::EXPENSE
                    || accrued.contains(&leg.account_ref);
                match leg.side {
                    Side::Debit if fixed_assets.contains(&leg.account_ref) => {
                        capex_debits.push((
                            leg.account_ref,
                            leg.amount.unit.0,
                            amount_magnitude(leg.amount.mantissa, "capitalized expense magnitude")?,
                        ));
                    }
                    Side::Credit if operating_cost => {
                        cost_credits.push(leg.account_ref);
                    }
                    _ => {}
                }
            }
            if !capex_debits.is_empty() && !cost_credits.is_empty() {
                capex_debits.sort_by_key(|(a, u, m)| (*a, *u, *m));
                cost_credits.sort_unstable();
                cost_credits.dedup();
                let (capex_acct, unit_id, capex_mag) = capex_debits[0];
                let mut cites = vec![Cite::Entry(e.vid), Cite::Account(capex_acct)];
                for c in cost_credits.iter().take(MAX_CITES - 2) {
                    cites.push(Cite::Account(*c));
                }
                let scale = crate::unit_scale(book, unit_id)?;
                let capex_code = snapshot
                    .accounts
                    .get(&capex_acct)
                    .map_or("?", |a| a.code.as_str());
                let credit_code = snapshot
                    .accounts
                    .get(&cost_credits[0])
                    .map_or("?", |a| a.code.as_str());
                out.push(finding(
                    Self::ID,
                    Severity::High,
                    Statistic {
                        name: "capitalized_expense_amount".into(),
                        value: capex_mag,
                        scale,
                        population,
                    },
                    cites,
                    format!(
                        "entry capitalizes {capex_mag} in unit {unit_id} by debiting capital asset {capex_code} and crediting operating cost {credit_code}"
                    ),
                ));
            }
        }
        Ok(out)
    }
}

/// `reversal.patterns` (plan §11.7, `FA-EVID-L50`): systematic reversal and
/// re-aging patterns (chains of Reversal/Replacement entries or cross-period
/// reversals). Version 2 selects the least successor entry VID as its
/// canonical chain witness, including when a replacement has two successors.
pub struct ReversalPatterns {
    params: Params,
}
procedure_boilerplate!(ReversalPatterns, "reversal.patterns");

impl Procedure for ReversalPatterns {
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
        let mut by_vid: BTreeMap<VId, &crate::SnapshotEntry> = BTreeMap::new();
        let mut superseded_by_map: BTreeMap<VId, VId> = BTreeMap::new();
        for e in &snapshot.entries {
            work.entry()?;
            by_vid.insert(e.vid, e);
            for s in &e.entry.proposal.supersession {
                work.compare(1)?;
                // A Replace publishes a reversal and a replacement against
                // one target. Apply the registered entry_vid tie-break to
                // the witness instead of depending on snapshot row order.
                superseded_by_map
                    .entry(s.target.vid)
                    .and_modify(|next| *next = (*next).min(e.vid))
                    .or_insert(e.vid);
            }
        }

        let population = snapshot.entries.len() as u64;
        let mut out = Vec::new();

        for e in &snapshot.entries {
            let Some(s) = e.entry.proposal.supersession.first() else {
                continue;
            };
            let target_vid = s.target.vid;
            work.compare(1)?;
            let Some(orig) = by_vid.get(&target_vid).copied() else {
                continue;
            };
            let cross_period = e.period != orig.period;
            let next_vid = superseded_by_map.get(&e.vid).copied();
            let chained = !orig.entry.proposal.supersession.is_empty() || next_vid.is_some();

            if cross_period || chained {
                let mut cites = vec![Cite::Entry(e.vid)];
                if orig.vid != e.vid {
                    cites.push(Cite::Entry(orig.vid));
                }
                if let Some(nvid) = next_vid
                    && nvid != e.vid
                    && nvid != orig.vid
                {
                    cites.push(Cite::Entry(nvid));
                }
                let pattern_len = cites.len() as u64;
                let severity = if chained {
                    Severity::High
                } else {
                    Severity::Medium
                };
                out.push(finding(
                    Self::ID,
                    severity,
                    Statistic::count("reversal_chain_entries", pattern_len, population),
                    cites,
                    format!(
                        "reversal/replacement pattern across {pattern_len} entries (cross_period={cross_period}, chained={chained}, {} -> {})",
                        orig.period, e.period
                    ),
                ));
            }
        }
        Ok(out)
    }
}

/// `confirm.coverage` (plan §11.7, `FA-EVID-L51`, AS 2310 / ISA 505):
/// external confirmation and attestation coverage over the accounts holding
/// the `cash` or `receivable` role. Flags accounts whose corroborated debit
/// share in basis points falls below `min_coverage_bps`. Version 2 selects by
/// role; version 1 guessed from code and name tokens (fa-kxc4).
pub struct ConfirmCoverage {
    params: Params,
}
procedure_boilerplate!(ConfirmCoverage, "confirm.coverage");

impl Procedure for ConfirmCoverage {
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
        let min_coverage_bps = self.params.get("min_coverage_bps")?;
        if !(0..=10_000).contains(&min_coverage_bps) {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "min_coverage_bps".into(),
                message: "must be in 0..=10000".into(),
            });
        }

        let confirmable = snapshot.role_population(Self::ID)?;
        // Collect accounts/periods covered by a RegisterEquals attestation
        let mut attested_cells: BTreeSet<(VId, u32, String)> = BTreeSet::new();
        for att in snapshot.attestations.values() {
            if let AttestationClaim::RegisterEquals(c) = &att.attestation.claim {
                attested_cells.insert((c.account, c.unit_id, c.period.clone()));
            }
        }
        // A closing balance corroborates its own entity's postings of the
        // period it closes, through its day, as far as they counted when it
        // was made. Its opening part was carried in, not confirmed, so it
        // earns no credit for earlier periods.
        type Confirmed<'a> =
            BTreeMap<(VId, &'a str, Option<VId>), Vec<(DateDay, DateDay, CommitSeq)>>;
        let scope = register_claim::CellScope::new(snapshot);
        let mut closed: Confirmed<'_> = BTreeMap::new();
        for (attestation, claim) in closing_claims(snapshot, None) {
            let day = claim.as_of_effective;
            if let (Some(unit), Some(period)) = (
                book.units.get(claim.balance.unit),
                register_claim::period_of(snapshot, day),
            ) {
                let entity =
                    scope.claimed_entity(Self::ID, attestation, claim.entity.as_deref())?;
                closed
                    .entry((claim.account, unit.code.as_str(), entity))
                    .or_default()
                    .push((period.start, day, claim.evaluated_known_at));
            }
        }
        let finalized = if closed.is_empty() {
            BTreeMap::new()
        } else {
            register_claim::finalizations(snapshot, work)?
        };
        let closes = |e: &SnapshotEntry, leg: &LegPayload| -> Result<bool, LanternError> {
            let day = e.entry.proposal.effective_date;
            let Some(spans) = book.units.get(leg.amount.unit).and_then(|unit| {
                closed.get(&(leg.account_ref, unit.code.as_str(), scope.leg_entity(leg)))
            }) else {
                return Ok(false);
            };
            let counts_from = fa_registers::contribution_seq(&e.entry, e.recorded_at, &finalized)?;
            Ok(spans
                .iter()
                .any(|(from, to, made)| *from <= day && day <= *to && counts_from <= *made))
        };

        let mut live = snapshot.live_postings()?;
        live.sort_by_key(|e| e.vid);

        // Per (account_vid, unit_id): (total_debit, corroborated_debit, uncorroborated_entries)
        let mut coverage: BTreeMap<(VId, u32), (i128, i128, Vec<VId>)> = BTreeMap::new();
        let mut population = 0u64;

        for e in &live {
            work.entry()?;
            let entry_reviewed = e.entry.proposal.evidence.iter().any(|ev| {
                let rvid = review_vid(book.book_id, &ev.document_oid);
                snapshot.attestations.contains_key(&rvid)
            });
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                if leg.side != Side::Debit || !confirmable.contains(&leg.account_ref) {
                    continue;
                }
                population += 1;
                let mag = amount_magnitude(leg.amount.mantissa, "confirm coverage magnitude")?;
                let cell_attested = attested_cells.contains(&(
                    leg.account_ref,
                    leg.amount.unit.0,
                    e.period.clone(),
                )) || closes(e, leg)?;
                let row = coverage
                    .entry((leg.account_ref, leg.amount.unit.0))
                    .or_default();
                row.0 = row
                    .0
                    .checked_add(mag)
                    .ok_or(LanternError::Overflow("confirm coverage total sum"))?;
                if entry_reviewed || cell_attested {
                    row.1 = row
                        .1
                        .checked_add(mag)
                        .ok_or(LanternError::Overflow("confirm coverage corroborated sum"))?;
                } else if row.2.len() < MAX_CITES - 1 {
                    row.2.push(e.vid);
                }
            }
        }

        let mut out = Vec::new();
        for ((acct_vid, unit_id), (total, corroborated, mut uncorroborated)) in coverage {
            work.compare(1)?;
            if total <= 0 {
                continue;
            }
            let cov_bps = amount_share_bps(corroborated, total, "confirm coverage bps")?;
            if cov_bps < min_coverage_bps {
                uncorroborated.sort_unstable();
                uncorroborated.dedup();
                let mut cites = vec![Cite::Account(acct_vid)];
                for evid in uncorroborated.into_iter().take(MAX_CITES - 1) {
                    cites.push(Cite::Entry(evid));
                }
                let code = snapshot
                    .accounts
                    .get(&acct_vid)
                    .map_or("?", |a| a.code.as_str());
                let unconfirmed_bps =
                    amount_difference(10_000, cov_bps, "confirm unconfirmed bps")?;
                let severity = if cov_bps
                    .checked_mul(2)
                    .is_some_and(|twice| twice < min_coverage_bps)
                {
                    Severity::High
                } else {
                    Severity::Medium
                };
                out.push(finding(
                    Self::ID,
                    severity,
                    Statistic {
                        name: "unconfirmed_share_bps".into(),
                        value: unconfirmed_bps,
                        scale: 0,
                        population,
                    },
                    cites,
                    format!(
                        "account {code} unit {unit_id} has {cov_bps} bps corroborated coverage ({corroborated}/{total}), below threshold {min_coverage_bps} bps"
                    ),
                ));
            }
        }
        Ok(out)
    }
}

/// `solvency.balance_sheet_test` (plan §11.6, `FA-EVID-L52`, `fa-8j3g`):
/// A balance-sheet screen over the signed native asset and liability basis,
/// with optional authenticated dated valuation inputs
/// (`SolvencyBalanceSheetTest::with_valuation_schedule` or inline
/// `fa:solvency-valuation:v1` entry extensions).
/// Version 2 preserves contra-accounts and applies the declared haircut once
/// to each unit's positive net asset basis, truncating toward zero. A negative
/// asset basis remains negative. `RegisterEquals` records are reconciliation
/// assertions, never valuation instructions.
pub struct SolvencyBalanceSheetTest {
    params: Params,
    valuation_schedule: Option<crate::solvency::AuthenticatedValuationSchedule>,
}

impl SolvencyBalanceSheetTest {
    pub const ID: &'static str = "solvency.balance_sheet_test";

    pub fn new() -> Result<Self, LanternError> {
        Ok(Self {
            params: Params::defaults(Self::ID)?,
            valuation_schedule: None,
        })
    }

    #[must_use]
    pub fn with(params: Params) -> Self {
        Self {
            params,
            valuation_schedule: None,
        }
    }

    #[must_use]
    pub fn with_valuation_schedule(
        params: Params,
        schedule: crate::solvency::AuthenticatedValuationSchedule,
    ) -> Self {
        Self {
            params,
            valuation_schedule: Some(schedule),
        }
    }
}

impl Procedure for SolvencyBalanceSheetTest {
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
        book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let haircut_bps = self.params.get("fair_value_haircut_bps")?;
        if !(0..=10_000).contains(&haircut_bps) {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "fair_value_haircut_bps".into(),
                message: "must be in 0..=10000".into(),
            });
        }

        if let Some(schedule) = &self.valuation_schedule {
            let report = crate::solvency::evaluate_balance_sheet_solvency(
                Self::ID,
                snapshot,
                book,
                haircut_bps,
                schedule,
                work,
            )?;
            return Ok(report.findings);
        }
        if let Some(inline_schedule) =
            crate::solvency::valuation_schedule_from_inline_extensions(Self::ID, snapshot)?
        {
            let report = crate::solvency::evaluate_balance_sheet_solvency(
                Self::ID,
                snapshot,
                book,
                haircut_bps,
                &inline_schedule,
                work,
            )?;
            return Ok(report.findings);
        }

        let through = snapshot.coordinate.effective_through;
        let mut live = snapshot.live_postings_through(through)?;
        live.sort_by_key(|e| e.vid);

        // Accumulate posted net debit-minus-credit per (account_vid, unit_id)
        let mut acct_net: BTreeMap<(VId, u32), i128> = BTreeMap::new();
        let mut unit_inputs: BTreeMap<u32, (BTreeSet<VId>, u64)> = BTreeMap::new();

        for e in &live {
            work.entry()?;
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                let Some(acct) = snapshot.accounts.get(&leg.account_ref) else {
                    continue;
                };
                let at = AccountType(acct.account_type);
                if !matches!(at, AccountType::ASSET | AccountType::LIABILITY) {
                    continue;
                }
                let signed = signed_leg(leg.side, leg.amount.mantissa)?;
                let cell = acct_net
                    .entry((leg.account_ref, leg.amount.unit.0))
                    .or_default();
                *cell = cell
                    .checked_add(signed)
                    .ok_or(LanternError::Overflow("solvency balance sheet fold"))?;
                let inputs = unit_inputs.entry(leg.amount.unit.0).or_default();
                inputs.0.insert(e.vid);
                inputs.1 += 1;
            }
        }

        // Aggregate signed bases before applying any haircut. Clamping one
        // credit Asset or debit Liability would erase a contra-account.
        // Per unit: (net assets, credit-minus-debit liabilities, citations).
        type UnitSolvency = (i128, i128, BTreeSet<VId>);
        let mut by_unit: BTreeMap<u32, UnitSolvency> = BTreeMap::new();
        for ((acct_vid, unit_id), posted_net) in acct_net {
            work.compare(1)?;
            let Some(acct) = snapshot.accounts.get(&acct_vid) else {
                continue;
            };
            let at = AccountType(acct.account_type);
            let row = by_unit.entry(unit_id).or_default();
            match at {
                AccountType::ASSET => {
                    row.0 = row
                        .0
                        .checked_add(posted_net)
                        .ok_or(LanternError::Overflow("solvency signed assets sum"))?;
                    row.2.insert(acct_vid);
                }
                AccountType::LIABILITY => {
                    row.1 = row
                        .1
                        .checked_sub(posted_net)
                        .ok_or(LanternError::Overflow("solvency liabilities sum"))?;
                    row.2.insert(acct_vid);
                }
                _ => {}
            }
        }

        let mut out = Vec::new();
        for (unit_id, (asset_basis, total_liabilities, accts)) in by_unit {
            let adjusted_assets = if asset_basis > 0 {
                let kept_bps = amount_difference(10_000, haircut_bps, "solvency asset haircut")?;
                amount_scaled_bps(asset_basis, kept_bps, "solvency asset haircut")?
            } else {
                asset_basis
            };
            if total_liabilities <= adjusted_assets {
                continue;
            }
            let deficit = total_liabilities
                .checked_sub(adjusted_assets)
                .ok_or(LanternError::Overflow("solvency deficit"))?;
            let mut cites: Vec<Cite> = accts.into_iter().map(Cite::Account).collect();
            let mut population = 0;
            if let Some((entries, count)) = unit_inputs.get(&unit_id) {
                population = *count;
                if cites.len() > MAX_CITES || entries.len() > MAX_CITES - cites.len() {
                    return Err(LanternError::Parameter {
                        procedure: Self::ID.into(),
                        name: "scope".into(),
                        message: format!(
                            "the complete signed solvency basis exceeds {MAX_CITES} citations; narrow the recorded/effective scope; no contributing account or entry is omitted"
                        ),
                    });
                }
                cites.extend(entries.iter().copied().map(Cite::Entry));
            }
            let scale = crate::unit_scale(book, unit_id)?;
            out.push(finding(
                Self::ID,
                Severity::Critical,
                Statistic {
                    name: "insolvency_deficit".into(),
                    value: deficit,
                    scale,
                    population: population.max(1),
                },
                cites,
                format!(
                    "unit {unit_id} signed balance-sheet deficit: asset_basis={asset_basis}, adjusted_assets={adjusted_assets}, total_liabilities={total_liabilities}, insolvency_deficit={deficit} (haircut_bps={haircut_bps}; declared book-basis screen, not a fair-value or legal conclusion)"
                ),
            ));
        }
        Ok(out)
    }
}

/// `solvency.cash_flow_test` (plan §11.6, `FA-EVID-L53`, `fa-5dpd`):
/// Equitable cash-flow solvency test (ability to pay debts as they come due).
/// Compares the balances of the accounts holding the `cash` role against
/// unpaid obligations and commitments maturing within `horizon_days` of the
/// coordinate's effective date (`as_of`), using an authenticated obligation
/// maturity schedule (`SolvencyCashFlowTest::with_schedule` or inline
/// `fa:obligation-maturity:v1` entry extensions) and checked civil-day
/// horizon arithmetic (`crate::solvency::checked_horizon_end`).
pub struct SolvencyCashFlowTest {
    params: Params,
    schedule: Option<crate::solvency::AuthenticatedObligationSchedule>,
    version: u16,
}

impl SolvencyCashFlowTest {
    pub const ID: &'static str = "solvency.cash_flow_test";

    pub fn new() -> Result<Self, LanternError> {
        Ok(Self::with(Params::defaults(Self::ID)?))
    }

    #[must_use]
    pub fn with(params: Params) -> Self {
        Self {
            params,
            schedule: None,
            version: 7,
        }
    }

    #[must_use]
    pub fn with_schedule(
        params: Params,
        schedule: crate::solvency::AuthenticatedObligationSchedule,
    ) -> Self {
        Self {
            schedule: Some(schedule),
            ..Self::with(params)
        }
    }

    pub(crate) fn same_day_order(
        value: i128,
    ) -> Result<crate::solvency::SameDayOrder, LanternError> {
        use crate::solvency::SameDayOrder::{ConservativeOutflowsFirst, EndOfDayNet};
        [ConservativeOutflowsFirst, EndOfDayNet]
            .into_iter()
            .find(|order| i128::from(order.tag()) == value)
            .ok_or_else(|| LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "same_day_order".into(),
                message: "use 1 for outflows first or 2 for end-of-day netting".into(),
            })
    }

    /// A request created with current defaults can subsequently select a
    /// retained version. Never sign a v7-only order override as v5 or v6.
    pub(crate) fn retained(mut params: Params, version: u16) -> Result<Self, LanternError> {
        if params
            .values
            .remove("same_day_order")
            .is_some_and(|v| v != 1)
        {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "same_day_order".into(),
                message: "select cash-flow version 7 to change the same-day order".into(),
            });
        }
        Ok(Self {
            params,
            schedule: None,
            version,
        })
    }

    fn findings_with_version(&self, mut findings: Vec<Finding>) -> Vec<Finding> {
        for finding in &mut findings {
            finding.version = self.version;
        }
        findings
    }
}

impl Procedure for SolvencyCashFlowTest {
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
        self.run_detailed(snapshot, book, work)
            .map(|(findings, _)| findings)
    }
    fn supplies_records(&self) -> bool {
        self.schedule.is_some()
    }
    fn run_detailed(
        &self,
        snapshot: &Snapshot,
        book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<(Vec<Finding>, crate::ProcedureDetail), LanternError> {
        let horizon_days = self.params.get_u32("horizon_days")?;
        let ordering = if self.version < 7 {
            None
        } else {
            Some(Self::same_day_order(self.params.get("same_day_order")?)?)
        };
        let position = crate::solvency::CashFlowPosition::select(snapshot, self.version)?;
        crate::solvency::checked_horizon_end(Self::ID, position.as_of, horizon_days)?;

        let inline = if self.schedule.is_none() {
            crate::solvency::inline_obligations(Self::ID, snapshot, &position)?
        } else {
            None
        };
        if let Some(schedule) = self.schedule.as_ref().or(inline.as_ref()) {
            let report = crate::solvency::evaluate_cash_flow_position(
                Self::ID,
                snapshot,
                book,
                crate::solvency::CashFlowHorizon {
                    days: horizon_days,
                    ordering,
                },
                schedule,
                work,
                position,
            )?;
            return Ok((
                self.findings_with_version(report.findings),
                crate::ProcedureDetail::ScheduledCashFlow(report.units),
            ));
        }

        crate::solvency::run_unscheduled_book_screen(
            Self::ID,
            self.version,
            snapshot,
            book,
            horizon_days,
            work,
            position,
        )
        .map(|findings| {
            (
                self.findings_with_version(findings),
                crate::ProcedureDetail::None,
            )
        })
    }
}

fn party_lookup_tables(snapshot: &Snapshot) -> (BTreeMap<VId, VId>, BTreeMap<VId, String>) {
    let mut pval_to_party = BTreeMap::new();
    let mut party_codes = BTreeMap::new();
    for p in snapshot.rea.parties.values() {
        pval_to_party.insert(p.dimension_value_vid, p.vid);
        pval_to_party.insert(p.vid, p.vid);
        party_codes.insert(p.vid, p.code.clone());
    }
    (pval_to_party, party_codes)
}

/// A party's code, or its vid in hex when it is not registered.
fn code_of(party_codes: &BTreeMap<VId, String>, party: VId) -> String {
    party_codes
        .get(&party)
        .cloned()
        .unwrap_or_else(|| format!("{:032x}", party.0))
}

/// A fully paid obligation leg's parts (fa-6l8g): each settlement target's
/// amount dated by that target, and any unsettled rest dated `fallback`, so a
/// payment of several invoices keeps each invoice's own date.
fn settled_parts(
    leg: &LegPayload,
    by_vid: &BTreeMap<VId, &crate::SnapshotEntry>,
    fallback: Option<DateDay>,
) -> Result<Vec<(i128, Option<DateDay>)>, LanternError> {
    let mut rest = amount_magnitude(leg.amount.mantissa, "leg magnitude")?;
    let mut parts = Vec::new();
    for settlement in &leg.settles {
        if settlement.amount.unit != leg.amount.unit {
            continue;
        }
        let take = amount_magnitude(settlement.amount.mantissa, "settlement magnitude")?.min(rest);
        if take == 0 {
            continue;
        }
        let dated = by_vid
            .get(&settlement.target.vid)
            .map(|target| target.entry.proposal.effective_date);
        parts.push((take, dated.or(fallback)));
        rest = amount_difference(rest, take, "settled parts")?;
    }
    if rest > 0 {
        parts.push((rest, fallback));
    }
    Ok(parts)
}

/// One unit's cash that no party's own legs account for (fa-6l8g,
/// [`attribution`]): its total, the entries and accounts that carry it, and
/// the parties those partitions name, whose figures it leaves incomplete.
#[derive(Clone, Debug, Default)]
struct Unresolved {
    amount: i128,
    entries: BTreeSet<VId>,
    accounts: BTreeSet<VId>,
    parties: BTreeSet<VId>,
}

impl Unresolved {
    fn add(
        &mut self,
        amount: i128,
        entry: VId,
        accounts: &BTreeSet<VId>,
        legs: &[Leg],
    ) -> Result<(), LanternError> {
        self.amount = amount_sum(self.amount, amount, "unresolved attribution")?;
        self.entries.insert(entry);
        self.accounts.extend(accounts.iter().copied());
        self.parties
            .extend(legs.iter().filter_map(|leg| match leg.named {
                Named::One(party) => Some(party),
                Named::None | Named::Several => None,
            }));
        Ok(())
    }

    /// The finding that reports it, with what it leaves incomplete.
    fn finding(
        &self,
        procedure: &str,
        scale: u8,
        population: u64,
        party_codes: &BTreeMap<VId, String>,
        incomplete: &str,
    ) -> Finding {
        let mut cites: Vec<Cite> = self.entries.iter().copied().map(Cite::Entry).collect();
        cites.extend(self.accounts.iter().copied().map(Cite::Account));
        cites.truncate(MAX_CITES);
        // By code, so the narrative reads the same whatever the parties' vids.
        let mut parties: Vec<String> = self
            .parties
            .iter()
            .map(|party| code_of(party_codes, *party))
            .collect();
        parties.sort();
        let prefix = format!(
            "unresolved attribution: {} of cash in {} entries is not accounted for by any one party's own legs (parties named: [",
            self.amount,
            self.entries.len(),
        );
        let suffix = format!("]); {incomplete}");
        let budget = crate::MAX_NARRATIVE_BYTES.saturating_sub(prefix.len() + suffix.len());
        let listed = crate::bounded_list(&parties, ", ", budget);
        finding(
            procedure,
            Severity::Medium,
            Statistic {
                name: "unresolved_attribution".into(),
                value: self.amount,
                scale,
                population: population.max(1),
            },
            cites,
            format!("{prefix}{listed}{suffix}"),
        )
    }
}

fn is_insider_at(snapshot: &Snapshot, party_vid: VId, as_of: DateDay) -> bool {
    if let Some(p) = snapshot.rea.parties.get(&party_vid)
        && matches!(
            p.kind,
            fa_model::PartyKind::RelatedEntity | fa_model::PartyKind::BeneficialOwner
        )
    {
        return true;
    }
    for &root in snapshot.rea.legal_entities.keys() {
        if snapshot
            .rea
            .related_as_of(root, as_of, 4)
            .iter()
            .any(|h| h.vid == party_vid)
        {
            return true;
        }
    }
    snapshot
        .rea
        .relationships
        .iter()
        .any(|r| r.spec.is_active_on(as_of) && (r.spec.from == party_vid || r.spec.to == party_vid))
}

/// `lookback.preferences` (plan §11.6, `FA-EVID-L54`):
/// Avoidable preference lookback under 11 U.S.C. §547(b)-(c). Identifies
/// transfers to creditors within `window_days` (or `insider_window_days` for
/// insiders under §101(31) via `RELATED_TO`/`OWNS`/`CONTROLS`) and computes:
/// - §547(c)(1) contemporaneous exchange (`days_to_pay <= contemporaneous_days`),
/// - §547(c)(2) ordinary course of business (`|days_to_pay - baseline_avg| <= ordinary_course_tolerance_days`),
/// - §547(c)(4) subsequent new value (unpaid subsequent credit extended after a preference transfer),
///
/// emitting net avoidable preference exposure per creditor. A transfer is a
/// credit to an account holding the `cash` role. Version 2 selects cash by
/// role; version 1 guessed it from code and name tokens (fa-kxc4). Version 3
/// pays each creditor only through its own obligation legs, each settlement
/// target keeping its own invoice date, and reports a transfer no one
/// creditor's legs account for as `unresolved_attribution` ([`attribution`],
/// fa-6l8g); version 2 gave every party an entry named the entry's whole
/// cash and one shared invoice date. Version 4 preserves full u32 lookbacks
/// and widens invoice-day subtraction; explicit version 3 retains its arithmetic.
pub struct LookbackPreferences {
    params: Params,
    version: u16,
}
procedure_boilerplate!(LookbackPreferences, "lookback.preferences", 4);

/// Subtract the complete duration before clipping the resulting civil day.
/// Every input day is at most i32::MAX and days is nonnegative, so conversion
/// can fail only below i32::MIN, where no earlier representable entry exists.
fn lookback_start(day: DateDay, days: u32) -> DateDay {
    DateDay(i32::try_from(i64::from(day.0) - i64::from(days)).unwrap_or(i32::MIN))
}

#[cfg(test)]
#[test]
fn lookback_start_preserves_full_duration_before_clipping_the_day() {
    // Pure arithmetic controls, not extreme-date posting-admission evidence.
    for (day, days, expected) in [
        (30, 0, 30),
        (30, 90, -60),
        (i32::MAX, 1, 2_147_483_646),
        (i32::MAX, 2_147_483_648, -1),
        (i32::MAX, u32::MAX, i32::MIN),
        (0, 2_147_483_648, i32::MIN),
        (0, u32::MAX, i32::MIN),
        (i32::MIN + 2, 2, i32::MIN),
        (i32::MIN + 2, 3, i32::MIN),
        (i32::MIN, 1, i32::MIN),
    ] {
        assert_eq!(lookback_start(DateDay(day), days), DateDay(expected));
    }
}

impl Procedure for LookbackPreferences {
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
        let window_days = self.params.get_u32("window_days")?;
        let insider_window_days = self.params.get_u32("insider_window_days")?;
        let baseline_days = self.params.get_u32("baseline_days")?;
        let ordinary_tol = self.params.get("ordinary_course_tolerance_days")?;
        let contemp_days = self.params.get("contemporaneous_days")?;

        if window_days == 0 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "window_days".into(),
                message: "must be >= 1".into(),
            });
        }
        if insider_window_days < window_days {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "insider_window_days".into(),
                message: "must be >= window_days".into(),
            });
        }
        if baseline_days == 0 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "baseline_days".into(),
                message: "must be >= 1".into(),
            });
        }
        if ordinary_tol < 0 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "ordinary_course_tolerance_days".into(),
                message: "must be >= 0".into(),
            });
        }
        if contemp_days < 0 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "contemporaneous_days".into(),
                message: "must be >= 0".into(),
            });
        }

        let through = snapshot.coordinate.effective_through;
        let cash = snapshot.role_population(Self::ID)?;
        let mut live = snapshot.live_postings_through(through)?;
        live.sort_by_key(|e| (e.entry.proposal.effective_date, e.vid));
        if live.is_empty() {
            return Ok(Vec::new());
        }

        let petition_date = through.unwrap_or_else(|| {
            live.iter()
                .map(|e| e.entry.proposal.effective_date)
                .max()
                .unwrap_or(DateDay(0))
        });

        let mut by_vid: BTreeMap<VId, &crate::SnapshotEntry> = BTreeMap::new();
        for e in &snapshot.entries {
            by_vid.insert(e.vid, e);
        }

        let (pval_to_party, party_codes) = party_lookup_tables(snapshot);

        #[derive(Clone, Debug)]
        enum CreditorEventKind {
            Payment {
                amount: i128,
                days_to_pay: Option<i128>,
            },
            NewValue {
                amount: i128,
            },
        }

        #[derive(Clone, Debug)]
        struct CreditorEvent {
            date: DateDay,
            vid: VId,
            kind: CreditorEventKind,
            accounts: BTreeSet<VId>,
        }

        // Per (party_vid, unit_id): chronological creditor events + latest unpaid invoice date
        let mut events_by_creditor: BTreeMap<(VId, u32), Vec<CreditorEvent>> = BTreeMap::new();
        let mut open_invoice_date: BTreeMap<(VId, u32), DateDay> = BTreeMap::new();
        // Payments no one creditor's own legs account for, inside the widest
        // (insider) lookback, per unit: they leave the exposure of every
        // creditor they name incomplete.
        let widest_start = if self.version == 3 {
            DateDay(
                petition_date
                    .0
                    .saturating_sub(i32::try_from(insider_window_days).unwrap_or(i32::MAX)),
            )
        } else {
            lookback_start(petition_date, insider_window_days)
        };
        let mut unresolved: BTreeMap<u32, Unresolved> = BTreeMap::new();
        let mut population = 0u64;
        let scope =
            crate::projection::entity_scope(live.iter().flat_map(|e| &e.entry.proposal.legs))?;

        /// One `(unit, legal entity)` partition of an entry (fa-6l8g): its
        /// cash credits (the transfer), its obligation debits (what the
        /// transfer pays), its liability credits (new value) and its debits.
        #[derive(Default)]
        struct Partition<'a> {
            cash: Vec<Leg>,
            obligations: Vec<(Leg, &'a LegPayload)>,
            liabilities: Vec<Leg>,
            debits: Vec<Leg>,
            accounts: BTreeSet<VId>,
        }

        for e in &live {
            work.entry()?;
            let eff = e.entry.proposal.effective_date;
            let mut partitions: BTreeMap<(u32, Option<VId>), Partition<'_>> = BTreeMap::new();
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                let Some(acct) = snapshot.accounts.get(&leg.account_ref) else {
                    continue;
                };
                let at = AccountType(acct.account_type);
                let one = Leg {
                    named: named(leg, &pval_to_party),
                    amount: amount_magnitude(leg.amount.mantissa, "leg magnitude")?,
                };
                let entity = crate::projection::scoped_entity(&scope, leg)?;
                let part = partitions.entry((leg.amount.unit.0, entity)).or_default();
                part.accounts.insert(leg.account_ref);
                if leg.side == Side::Debit {
                    part.debits.push(one);
                }
                match (leg.side, at) {
                    (Side::Credit, AccountType::ASSET) if cash.contains(&leg.account_ref) => {
                        part.cash.push(one);
                    }
                    (Side::Debit, AccountType::LIABILITY | AccountType::EXPENSE) => {
                        part.obligations.push((one, leg));
                    }
                    (Side::Credit, AccountType::LIABILITY) => part.liabilities.push(one),
                    _ => {}
                }
            }

            for (&(unit_id, _), part) in &partitions {
                if !part.cash.is_empty() && !part.obligations.is_empty() {
                    // A transfer: each creditor is paid only through its own
                    // obligation legs.
                    let group: Vec<Leg> = part.obligations.iter().map(|(leg, _)| *leg).collect();
                    let paid = attribute(&part.cash, &group)?;
                    if !paid.party_movement {
                        continue;
                    }
                    if paid.unresolved > 0 && eff >= widest_start && eff <= petition_date {
                        let mut named_legs = part.cash.clone();
                        named_legs.extend(group.iter().copied());
                        unresolved.entry(unit_id).or_default().add(
                            paid.unresolved,
                            e.vid,
                            &part.accounts,
                            &named_legs,
                        )?;
                    }
                    for (&party_vid, share) in &paid.parties {
                        if share.cash == 0 {
                            continue;
                        }
                        population += 1;
                        let key = (party_vid, unit_id);
                        let fallback = e
                            .entry
                            .proposal
                            .document_date
                            .or_else(|| open_invoice_date.get(&key).copied());
                        let own: Vec<&LegPayload> = part
                            .obligations
                            .iter()
                            .zip(&paid.owners)
                            .filter(|(_, owner)| **owner == Some(party_vid))
                            .map(|((_, leg), _)| *leg)
                            .collect();
                        // Paid in full, each settlement target keeps its own
                        // invoice date; paid short (one creditor), the
                        // payment is dated from its earliest target.
                        let parts = if share.cash == share.margin {
                            let mut parts = Vec::new();
                            for leg in own {
                                parts.extend(settled_parts(leg, &by_vid, fallback)?);
                            }
                            parts
                        } else {
                            let earliest = own
                                .iter()
                                .flat_map(|leg| leg.settles.iter())
                                .filter_map(|s| {
                                    by_vid
                                        .get(&s.target.vid)
                                        .map(|t| t.entry.proposal.effective_date)
                                })
                                .min();
                            vec![(share.cash, earliest.or(fallback))]
                        };
                        open_invoice_date.remove(&key);
                        let events = events_by_creditor.entry(key).or_default();
                        for (amount, invoice) in parts {
                            events.push(CreditorEvent {
                                date: eff,
                                vid: e.vid,
                                kind: CreditorEventKind::Payment {
                                    amount,
                                    days_to_pay: invoice
                                        .map(|d| {
                                            if self.version == 3 {
                                                // Preserve successful retained arithmetic;
                                                // overflowing spans previously panicked.
                                                eff.0
                                                    .checked_sub(d.0)
                                                    .map(|days| i128::from(days.max(0)))
                                                    .ok_or(LanternError::Overflow(
                                                        "preference days-to-pay",
                                                    ))
                                            } else {
                                                Ok(i128::from(
                                                    (i64::from(eff.0) - i64::from(d.0)).max(0),
                                                ))
                                            }
                                        })
                                        .transpose()?,
                                },
                                accounts: part.accounts.clone(),
                            });
                        }
                    }
                } else if part.cash.is_empty() && !part.liabilities.is_empty() {
                    // New value: credit each creditor extends through its own
                    // liability legs (or the one party the debits name).
                    let mut extended: BTreeMap<VId, i128> = BTreeMap::new();
                    for (leg, owner) in part
                        .liabilities
                        .iter()
                        .zip(owners(&part.liabilities, &part.debits))
                    {
                        if let Some(party_vid) = owner {
                            let total = extended.entry(party_vid).or_default();
                            *total = amount_sum(*total, leg.amount, "preference new value")?;
                        }
                    }
                    for (party_vid, amount) in extended {
                        population += 1;
                        let key = (party_vid, unit_id);
                        let inv_d = e.entry.proposal.document_date.unwrap_or(eff);
                        open_invoice_date
                            .entry(key)
                            .and_modify(|d| {
                                if inv_d < *d {
                                    *d = inv_d;
                                }
                            })
                            .or_insert(inv_d);
                        events_by_creditor
                            .entry(key)
                            .or_default()
                            .push(CreditorEvent {
                                date: eff,
                                vid: e.vid,
                                kind: CreditorEventKind::NewValue { amount },
                                accounts: part.accounts.clone(),
                            });
                    }
                }
            }
        }

        let mut out = Vec::new();
        for ((party_vid, unit_id), evs) in events_by_creditor {
            work.compare(1)?;
            let insider = evs
                .iter()
                .any(|ev| is_insider_at(snapshot, party_vid, ev.date))
                || is_insider_at(snapshot, party_vid, petition_date);
            let lookback = if insider {
                insider_window_days
            } else {
                window_days
            };
            let (pref_start, base_start) = if self.version == 3 {
                let pref_start = DateDay(petition_date.0.saturating_sub(lookback as i32));
                (
                    pref_start,
                    DateDay(pref_start.0.saturating_sub(baseline_days as i32)),
                )
            } else {
                let pref_start = lookback_start(petition_date, lookback);
                (pref_start, lookback_start(pref_start, baseline_days))
            };

            // Compute baseline average days-to-pay in [base_start, pref_start)
            let mut base_sum = 0i128;
            let mut base_cnt = 0i128;
            for ev in &evs {
                if ev.date >= base_start
                    && ev.date < pref_start
                    && let CreditorEventKind::Payment {
                        days_to_pay: Some(dtp),
                        ..
                    } = ev.kind
                {
                    base_sum = amount_sum(base_sum, dtp, "preference baseline days")?;
                    base_cnt = amount_sum(base_cnt, 1, "preference baseline count")?;
                }
            }
            let baseline_avg = base_sum.checked_div(base_cnt);

            let mut gross_preference = 0i128;
            let mut c1_contemporaneous = 0i128;
            let mut c2_ordinary_course = 0i128;
            let mut c4_new_value = 0i128;
            let mut unprotected_running = 0i128;
            let mut seen_pref_payment = false;
            let mut cited_accts: BTreeSet<VId> = BTreeSet::new();
            let mut cited_entries: BTreeSet<VId> = BTreeSet::new();

            for ev in &evs {
                if ev.date < pref_start || ev.date > petition_date {
                    continue;
                }
                match ev.kind {
                    CreditorEventKind::Payment {
                        amount,
                        days_to_pay,
                    } => {
                        seen_pref_payment = true;
                        gross_preference = gross_preference
                            .checked_add(amount)
                            .ok_or(LanternError::Overflow("preference gross sum"))?;
                        cited_entries.insert(ev.vid);
                        cited_accts.extend(ev.accounts.iter().copied());

                        if days_to_pay.is_some_and(|d| d <= contemp_days) {
                            c1_contemporaneous = c1_contemporaneous
                                .checked_add(amount)
                                .ok_or(LanternError::Overflow("preference c1 sum"))?;
                        } else if let (Some(d), Some(avg)) = (days_to_pay, baseline_avg)
                            && u128::try_from(ordinary_tol).is_ok_and(|tol| d.abs_diff(avg) <= tol)
                        {
                            c2_ordinary_course = c2_ordinary_course
                                .checked_add(amount)
                                .ok_or(LanternError::Overflow("preference c2 sum"))?;
                        } else {
                            unprotected_running = unprotected_running
                                .checked_add(amount)
                                .ok_or(LanternError::Overflow("preference unprotected sum"))?;
                        }
                    }
                    CreditorEventKind::NewValue { amount } if seen_pref_payment => {
                        let offset = amount.min(unprotected_running);
                        if offset > 0 {
                            unprotected_running = amount_difference(
                                unprotected_running,
                                offset,
                                "preference new value",
                            )?;
                            c4_new_value = c4_new_value
                                .checked_add(offset)
                                .ok_or(LanternError::Overflow("preference c4 sum"))?;
                            cited_entries.insert(ev.vid);
                            cited_accts.extend(ev.accounts.iter().copied());
                        }
                    }
                    CreditorEventKind::NewValue { .. } => {}
                }
            }

            if gross_preference == 0 || unprotected_running == 0 {
                continue;
            }

            let mut cites: Vec<Cite> = cited_accts.into_iter().map(Cite::Account).collect();
            for evid in cited_entries {
                if cites.len() < MAX_CITES {
                    cites.push(Cite::Entry(evid));
                }
            }
            cites.truncate(MAX_CITES);
            let party_code = code_of(&party_codes, party_vid);
            let scale = crate::unit_scale(book, unit_id)?;
            let complete = !unresolved
                .get(&unit_id)
                .is_some_and(|u| u.parties.contains(&party_vid));
            out.push(finding(
                Self::ID,
                Severity::High,
                Statistic {
                    name: "net_preference_exposure".into(),
                    value: unprotected_running,
                    scale,
                    population: population.max(1),
                },
                cites,
                format!(
                    "creditor {party_code} (insider={insider}): gross_preference={gross_preference}, c1_contemporaneous={c1_contemporaneous}, c2_ordinary_course={c2_ordinary_course}, c4_new_value={c4_new_value}, net_exposure={unprotected_running}, attribution={}",
                    if complete { "complete" } else { "incomplete" }
                ),
            ));
        }
        for (unit_id, u) in &unresolved {
            out.push(u.finding(
                Self::ID,
                crate::unit_scale(book, *unit_id)?,
                population,
                &party_codes,
                "the exposure of each creditor named is incomplete",
            ));
        }
        for finding in &mut out {
            finding.version = self.version;
        }
        Ok(out)
    }
}

/// `lookback.fraudulent_transfer` (plan §11.6, `FA-EVID-L55`):
/// Constructive and actual fraudulent transfer lookback under 11 U.S.C. §548
/// (`section_548_days`) and UVTA §9 (`uvta_days`). Scans asset outflows for
/// badges of fraud:
/// 1. Transfer to an insider/related party (`RELATED_TO`/`OWNS`/`CONTROLS`),
/// 2. Transfer while balance-sheet insolvent,
/// 3. Absence of corroborating evidence (`evidence` empty),
/// 4. Manual/concealed or round-amount outflow.
///
/// Version 2 subtracts the full u32 lookbacks before clipping the civil day;
/// explicit version 1 retains its original signed narrowing for replay.
pub struct LookbackFraudulentTransfer {
    params: Params,
    version: u16,
}
procedure_boilerplate!(
    LookbackFraudulentTransfer,
    "lookback.fraudulent_transfer",
    2
);

impl Procedure for LookbackFraudulentTransfer {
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
        let s548_days = self.params.get_u32("section_548_days")?;
        let uvta_days = self.params.get_u32("uvta_days")?;
        if s548_days == 0 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "section_548_days".into(),
                message: "must be >= 1".into(),
            });
        }
        if uvta_days < s548_days {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "uvta_days".into(),
                message: "must be >= section_548_days".into(),
            });
        }

        let through = snapshot.coordinate.effective_through;
        let mut live = snapshot.live_postings_through(through)?;
        live.sort_by_key(|e| (e.entry.proposal.effective_date, e.vid));
        if live.is_empty() {
            return Ok(Vec::new());
        }

        let petition_date = through.unwrap_or_else(|| {
            live.iter()
                .map(|e| e.entry.proposal.effective_date)
                .max()
                .unwrap_or(DateDay(0))
        });
        let (uvta_start, s548_start) = if self.version == 1 {
            (
                DateDay(petition_date.0.saturating_sub(uvta_days as i32)),
                DateDay(petition_date.0.saturating_sub(s548_days as i32)),
            )
        } else {
            (
                lookback_start(petition_date, uvta_days),
                lookback_start(petition_date, s548_days),
            )
        };

        let (pval_to_party, _) = party_lookup_tables(snapshot);
        let mut running_assets: BTreeMap<u32, i128> = BTreeMap::new();
        let mut running_liabs: BTreeMap<u32, i128> = BTreeMap::new();
        let population = live.len() as u64;
        let mut out = Vec::new();

        for e in &live {
            work.entry()?;
            let eff = e.entry.proposal.effective_date;
            let mut asset_cr: BTreeMap<u32, i128> = BTreeMap::new();
            let mut asset_dr: BTreeMap<u32, i128> = BTreeMap::new();
            let mut liab_dr: BTreeMap<u32, i128> = BTreeMap::new();
            let mut liab_cr: BTreeMap<u32, i128> = BTreeMap::new();
            let mut accts_by_unit: BTreeMap<u32, BTreeSet<VId>> = BTreeMap::new();
            let mut parties: BTreeSet<VId> = BTreeSet::new();

            for leg in &e.entry.proposal.legs {
                work.leg()?;
                for &(_, d) in &leg.dimension_set {
                    if let Some(&pvid) = pval_to_party.get(&d) {
                        parties.insert(pvid);
                    }
                }
                let Some(acct) = snapshot.accounts.get(&leg.account_ref) else {
                    continue;
                };
                let at = AccountType(acct.account_type);
                let mag = amount_magnitude(leg.amount.mantissa, "leg magnitude")?;
                let u = leg.amount.unit.0;
                accts_by_unit.entry(u).or_default().insert(leg.account_ref);

                // (this entry's side total, the running balance, increases?)
                let (side_total, running, increases) = match (leg.side, at) {
                    (Side::Debit, AccountType::ASSET) => (&mut asset_dr, &mut running_assets, true),
                    (Side::Credit, AccountType::ASSET) => {
                        (&mut asset_cr, &mut running_assets, false)
                    }
                    (Side::Credit, AccountType::LIABILITY) => {
                        (&mut liab_cr, &mut running_liabs, true)
                    }
                    (Side::Debit, AccountType::LIABILITY) => {
                        (&mut liab_dr, &mut running_liabs, false)
                    }
                    _ => continue,
                };
                let total = side_total.entry(u).or_default();
                *total = amount_sum(*total, mag, "fraudulent transfer entry sum")?;
                let balance = running.entry(u).or_default();
                *balance = if increases {
                    amount_sum(*balance, mag, "fraudulent transfer running balance")?
                } else {
                    amount_difference(*balance, mag, "fraudulent transfer running balance")?
                };
            }

            if eff < uvta_start || eff > petition_date {
                continue;
            }

            let insider = parties
                .iter()
                .any(|&pvid| is_insider_at(snapshot, pvid, eff));
            let uncorroborated = e.entry.proposal.evidence.is_empty();
            let opened_desc = e
                .entry
                .proposal
                .description
                .open(&book.seal_key, fa_model::limits::MAX_DESCRIPTION_BYTES)
                .unwrap_or_default();
            let thin_desc = opened_desc.trim().len() < 12;

            for (&unit_id, &cr) in &asset_cr {
                work.compare(1)?;
                let dr = asset_dr.get(&unit_id).copied().unwrap_or(0);
                let l_dr = liab_dr.get(&unit_id).copied().unwrap_or(0);
                // Net value leaving the estate without commensurate asset receipt or
                // debt reduction. All three are nonnegative, so each step that
                // remains positive is exact.
                if cr <= dr {
                    continue;
                }
                let after_receipts = amount_difference(cr, dr, "fraudulent transfer outflow")?;
                if after_receipts <= l_dr {
                    continue;
                }
                let uncompensated_outflow =
                    amount_difference(after_receipts, l_dr, "fraudulent transfer outflow")?;
                let cur_assets = running_assets.get(&unit_id).copied().unwrap_or(0);
                let cur_liabs = running_liabs.get(&unit_id).copied().unwrap_or(0);
                let insolvent = cur_liabs > cur_assets;
                let round_or_thin = thin_desc || (uncompensated_outflow % 100_000 == 0);

                // Require either insider transfer OR insolvency as an anchor badge, plus >= 2 total badges
                if !insider && !insolvent {
                    continue;
                }
                let badge_count = u8::from(insider)
                    + u8::from(insolvent)
                    + u8::from(uncorroborated)
                    + u8::from(round_or_thin);
                if badge_count < 2 {
                    continue;
                }

                let window = if eff >= s548_start {
                    "11_usc_548"
                } else {
                    "uvta_section_9"
                };
                let severity = if eff >= s548_start && insider && insolvent {
                    Severity::Critical
                } else {
                    Severity::High
                };
                let mut cites: Vec<Cite> = accts_by_unit
                    .get(&unit_id)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(Cite::Account)
                    .collect();
                cites.push(Cite::Entry(e.vid));
                if snapshot.periods.contains_key(&e.period) {
                    cites.push(Cite::Period(e.period.clone()));
                }
                cites.truncate(MAX_CITES);
                let scale = crate::unit_scale(book, unit_id)?;
                out.push(finding(
                    Self::ID,
                    severity,
                    Statistic {
                        name: "fraudulent_transfer_amount".into(),
                        value: uncompensated_outflow,
                        scale,
                        population: population.max(1),
                    },
                    cites,
                    format!(
                        "window {window}: asset outflow {uncompensated_outflow} with {badge_count} badge(s) of fraud (insider={insider}, insolvent={insolvent}, uncorroborated={uncorroborated}, round_or_thin={round_or_thin})"
                    ),
                ));
            }
        }
        for finding in &mut out {
            finding.version = self.version;
        }
        Ok(out)
    }
}

#[derive(Clone, Debug)]
struct InvestorPosition {
    party_vid: VId,
    party_code: String,
    unit_id: u32,
    cash_in: i128,
    cash_out: i128,
    transfer_in: i128,
    transfer_out: i128,
    first_inflow_date: Option<DateDay>,
    first_entry_vid: VId,
    accounts: BTreeSet<VId>,
    entries: BTreeSet<VId>,
}

/// The investor population: positions, ending cash per unit, the movement
/// count, and per unit the cash no one investor's own legs account for.
struct InvestorPopulation {
    positions: Vec<InvestorPosition>,
    cash_by_unit: BTreeMap<u32, i128>,
    population: u64,
    unresolved: BTreeMap<u32, Unresolved>,
}

/// Collect investor cash-in and cash-out positions per `(party_vid, unit_id)`,
/// plus ending positive cash balance per `unit_id`, for `procedure`. Cash is
/// the accounts holding its `cash` role (required); an entry is an investor
/// movement when its contra leg is on an Equity account or one holding the
/// `investor_capital` role. Version 1 guessed both from code and name tokens
/// and from words in the entry's description (fa-kxc4). Version 3 attributes
/// each entry's cash per `(unit, legal entity)` partition to the investors
/// whose own legs fund or receive it ([`attribution`], fa-6l8g); version 2
/// gave every party an entry named its whole cash. Version 4 keeps in the
/// population only parties with an investor movement (fa-yugf.83); version 3
/// kept every party with attributed cash in. Only Ponzi version 5 enables
/// `posted_principal_transfer_v1`; the version 4 distributions still use
/// actual cash alone and never treat transfers as distributable cash.
fn collect_investor_positions(
    procedure: &str,
    snapshot: &Snapshot,
    work: &mut Meter<'_>,
    principal_transfers: bool,
) -> Result<InvestorPopulation, LanternError> {
    let cash = snapshot.required_role(procedure, "cash")?;
    let investor_capital = snapshot.role_accounts(procedure, "investor_capital")?;
    let investor_transfer = if principal_transfers {
        snapshot.role_accounts(procedure, "investor_transfer")?
    } else {
        BTreeSet::new()
    };
    let through = snapshot.coordinate.effective_through;
    let mut live = snapshot.live_postings_through(through)?;
    live.sort_by_key(|e| (e.entry.proposal.effective_date, e.vid));
    let scope = crate::projection::entity_scope(live.iter().flat_map(|e| &e.entry.proposal.legs))?;

    let (pval_to_party, party_codes) = party_lookup_tables(snapshot);
    let mut positions: BTreeMap<(VId, u32), InvestorPosition> = BTreeMap::new();
    let mut explicit_investor_party: BTreeSet<(VId, u32)> = BTreeSet::new();
    let mut cash_balance_by_unit: BTreeMap<u32, i128> = BTreeMap::new();
    let mut unresolved: BTreeMap<u32, Unresolved> = BTreeMap::new();
    let mut population = 0u64;

    /// One `(unit, legal entity)` partition of an entry: cash in and out,
    /// the non-cash credits that fund cash in, the non-cash debits that
    /// receive cash out, whether a contra leg is investor capital, and every
    /// account.
    #[derive(Default)]
    struct Partition {
        cash_in: Vec<Leg>,
        cash_out: Vec<Leg>,
        funders: Vec<Leg>,
        payees: Vec<Leg>,
        investor_contra: bool,
        accounts: BTreeSet<VId>,
        principal: investor_transfers::Partition,
    }

    for e in &live {
        work.entry()?;
        let eff = e.entry.proposal.effective_date;
        let mut partitions: BTreeMap<(u32, Option<VId>), Partition> = BTreeMap::new();

        for leg in &e.entry.proposal.legs {
            work.leg()?;
            let Some(acct) = snapshot.accounts.get(&leg.account_ref) else {
                continue;
            };
            let at = AccountType(acct.account_type);
            let mag = amount_magnitude(leg.amount.mantissa, "leg magnitude")?;
            let u = leg.amount.unit.0;
            let one = Leg {
                named: named(leg, &pval_to_party),
                amount: mag,
            };
            let entity = crate::projection::scoped_entity(&scope, leg)?;
            let part = partitions.entry((u, entity)).or_default();
            part.accounts.insert(leg.account_ref);

            if principal_transfers {
                let investor =
                    at == AccountType::EQUITY || investor_capital.contains(&leg.account_ref);
                let clearing = investor_transfer.contains(&leg.account_ref);
                if clearing && (cash.contains(&leg.account_ref) || investor) {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: investor_transfers::RULE.into(),
                        message:
                            "an investor_transfer account cannot also be cash or investor capital"
                                .into(),
                    });
                }
                if cash.contains(&leg.account_ref) {
                    part.principal.cash = true;
                } else if investor {
                    part.principal.investors.push((leg.side, one));
                } else if clearing {
                    part.principal.clearing.push((leg.side, one));
                } else {
                    part.principal.other = true;
                }
            }

            if cash.contains(&leg.account_ref) {
                let balance = cash_balance_by_unit.entry(u).or_default();
                match leg.side {
                    Side::Debit => {
                        *balance = amount_sum(*balance, mag, "investor cash balance")?;
                        part.cash_in.push(one);
                    }
                    Side::Credit => {
                        *balance = amount_difference(*balance, mag, "investor cash balance")?;
                        part.cash_out.push(one);
                    }
                }
                continue;
            }
            if at == AccountType::EQUITY || investor_capital.contains(&leg.account_ref) {
                part.investor_contra = true;
            }
            match leg.side {
                Side::Credit => part.funders.push(one),
                Side::Debit => part.payees.push(one),
            }
        }

        for (&(unit_id, _), part) in &partitions {
            let transfers = if principal_transfers {
                part.principal.movements(procedure, e.vid, unit_id, work)?
            } else {
                BTreeMap::new()
            };
            let inflow = attribute(&part.cash_in, &part.funders)?;
            let outflow = attribute(&part.cash_out, &part.payees)?;
            for (flow, cash_legs, group) in [
                (&inflow, &part.cash_in, &part.funders),
                (&outflow, &part.cash_out, &part.payees),
            ] {
                if flow.unresolved > 0 {
                    let mut legs = cash_legs.clone();
                    legs.extend(group.iter().copied());
                    unresolved.entry(unit_id).or_default().add(
                        flow.unresolved,
                        e.vid,
                        &part.accounts,
                        &legs,
                    )?;
                }
            }
            let mut moved: BTreeMap<VId, (i128, i128, i128, i128)> = BTreeMap::new();
            for (party_vid, share) in &inflow.parties {
                moved.entry(*party_vid).or_default().0 = share.cash;
            }
            for (party_vid, share) in &outflow.parties {
                moved.entry(*party_vid).or_default().1 = share.cash;
            }
            for (party_vid, (incoming, outgoing)) in transfers {
                let movement = moved.entry(party_vid).or_default();
                movement.2 = incoming;
                movement.3 = outgoing;
            }
            for (party_vid, (dr, cr, transfer_in, transfer_out)) in moved {
                if dr == 0 && cr == 0 && transfer_in == 0 && transfer_out == 0 {
                    continue;
                }
                if part.investor_contra {
                    explicit_investor_party.insert((party_vid, unit_id));
                }
                population += 1;
                let pos =
                    positions
                        .entry((party_vid, unit_id))
                        .or_insert_with(|| InvestorPosition {
                            party_vid,
                            party_code: code_of(&party_codes, party_vid),
                            unit_id,
                            cash_in: 0,
                            cash_out: 0,
                            transfer_in: 0,
                            transfer_out: 0,
                            first_inflow_date: None,
                            first_entry_vid: e.vid,
                            accounts: BTreeSet::new(),
                            entries: BTreeSet::new(),
                        });
                if e.vid < pos.first_entry_vid {
                    pos.first_entry_vid = e.vid;
                }
                if dr > 0 {
                    pos.cash_in = pos
                        .cash_in
                        .checked_add(dr)
                        .ok_or(LanternError::Overflow("investor cash_in sum"))?;
                }
                // First principal funding includes an admitted transfer-in;
                // no source time or originating investor cohort is inferred.
                if (dr > 0 || transfer_in > 0) && pos.first_inflow_date.is_none_or(|d| eff < d) {
                    pos.first_inflow_date = Some(eff);
                }
                if cr > 0 {
                    pos.cash_out = pos
                        .cash_out
                        .checked_add(cr)
                        .ok_or(LanternError::Overflow("investor cash_out sum"))?;
                }
                pos.transfer_in = amount_sum(pos.transfer_in, transfer_in, "investor transfer in")?;
                pos.transfer_out =
                    amount_sum(pos.transfer_out, transfer_out, "investor transfer out")?;
                pos.accounts.extend(part.accounts.iter().copied());
                pos.entries.insert(e.vid);
            }
        }
    }

    // Retain only investors: parties with an investor movement, whose
    // contra leg is on an Equity account or one holding the investor_capital
    // role (the registry summary; fa-yugf.83). A member's other attributed
    // cash still counts, so a payout booked through an expense account still
    // reaches its investor; a vendor's refund makes no one an investor.
    let positions: Vec<InvestorPosition> = positions
        .into_iter()
        .filter(|(k, _)| explicit_investor_party.contains(k))
        .map(|(_, p)| p)
        .collect();

    Ok(InvestorPopulation {
        positions,
        cash_by_unit: cash_balance_by_unit,
        population,
        unresolved,
    })
}

/// The net losers' total unrecovered principal, `sum(cash_in - cash_out)`.
fn unrecovered_total(
    losers: &[InvestorPosition],
    accumulator: &'static str,
) -> Result<i128, LanternError> {
    losers.iter().try_fold(0i128, |total, p| {
        amount_sum(
            total,
            amount_difference(p.cash_in, p.cash_out, accumulator)?,
            accumulator,
        )
    })
}

/// `ponzi.net_investment` (plan §11.5, `FA-EVID-L56`):
/// Madoff net-equity Ponzi schedule (*In re Bernard L. Madoff Investment
/// Securities LLC*, 654 F.3d 229). Computes per-investor `cash_in - cash_out`,
/// assigns investor cohorts by first-inflow date (`cohort_window_days`), and
/// classifies net losers (net equity claims) and net winners (fictitious
/// profits subject to clawback). Version 3 reads investor cash attributed
/// through each investor's own legs ([`collect_investor_positions`],
/// fa-6l8g), marks an investor whose figures unresolved cash may touch
/// `attribution=incomplete`, and reports that cash as
/// `unresolved_attribution`. Version 5 adds `posted_principal_transfer_v1`:
/// explicitly declared cash-free principal transfers, at their posted amounts,
/// move principal separately from cash. A transfer-in starts the recipient's
/// funding cohort; no originating balance cap or legal transfer credit is
/// inferred. The native principal record, including any source-supplied credit,
/// remains the input rather than a conclusion established by this procedure.
pub struct PonziNetInvestment {
    params: Params,
}
procedure_boilerplate!(PonziNetInvestment, "ponzi.net_investment");

impl Procedure for PonziNetInvestment {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        5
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
        let cohort_window_days = self.params.get_u32("cohort_window_days")?;
        if cohort_window_days == 0 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "cohort_window_days".into(),
                message: "must be >= 1".into(),
            });
        }

        let InvestorPopulation {
            positions: investors,
            population,
            unresolved,
            ..
        } = collect_investor_positions(Self::ID, snapshot, work, true)?;
        if investors.is_empty() && unresolved.is_empty() {
            return Ok(Vec::new());
        }
        let complete = |pos: &InvestorPosition| {
            if unresolved
                .get(&pos.unit_id)
                .is_some_and(|u| u.parties.contains(&pos.party_vid))
            {
                "incomplete"
            } else {
                "complete"
            }
        };

        let earliest_inflow = investors
            .iter()
            .filter_map(|p| p.first_inflow_date)
            .min()
            .unwrap_or(DateDay(0));

        let mut out = Vec::new();
        for pos in investors {
            work.compare(1)?;
            let attribution = complete(&pos);
            let cohort = pos.first_inflow_date.map_or(1u64, |d| {
                // DateDay admits the entire i32 domain: its positive span
                // fits u32, but a one-day cohort index can be 2^32.
                let span = (i64::from(d.0) - i64::from(earliest_inflow.0)).max(0);
                span.unsigned_abs() / u64::from(cohort_window_days) + 1
            });
            let mut cites: Vec<Cite> = pos.accounts.into_iter().map(Cite::Account).collect();
            for evid in pos.entries {
                if cites.len() < MAX_CITES {
                    cites.push(Cite::Entry(evid));
                }
            }
            cites.truncate(MAX_CITES);
            let scale = crate::unit_scale(book, pos.unit_id)?;
            let principal_in = amount_sum(pos.cash_in, pos.transfer_in, "ponzi principal in")?;
            let principal_out = amount_sum(pos.cash_out, pos.transfer_out, "ponzi principal out")?;
            if principal_out > principal_in {
                let clawback = amount_difference(principal_out, principal_in, "ponzi clawback")?;
                out.push(finding(
                    Self::ID,
                    Severity::High,
                    Statistic {
                        name: "fictitious_profit_clawback".into(),
                        value: clawback,
                        scale,
                        population: population.max(1),
                    },
                    cites,
                    format!(
                        "investor {} (cohort {cohort}, status=net_winner): cash_in={}, cash_out={}, transfer_in={}, transfer_out={}, fictitious_profit_clawback={clawback}, principal_rule={}, attribution={attribution}",
                        pos.party_code, pos.cash_in, pos.cash_out, pos.transfer_in, pos.transfer_out, investor_transfers::RULE
                    ),
                ));
            } else if principal_in > principal_out {
                let claim = amount_difference(principal_in, principal_out, "ponzi net equity")?;
                out.push(finding(
                    Self::ID,
                    Severity::Medium,
                    Statistic {
                        name: "net_equity_claim".into(),
                        value: claim,
                        scale,
                        population: population.max(1),
                    },
                    cites,
                    format!(
                        "investor {} (cohort {cohort}, status=net_loser): cash_in={}, cash_out={}, transfer_in={}, transfer_out={}, net_equity_claim={claim}, principal_rule={}, attribution={attribution}",
                        pos.party_code, pos.cash_in, pos.cash_out, pos.transfer_in, pos.transfer_out, investor_transfers::RULE
                    ),
                ));
            }
        }
        let (_, party_codes) = party_lookup_tables(snapshot);
        for (unit_id, u) in &unresolved {
            out.push(u.finding(
                Self::ID,
                crate::unit_scale(book, *unit_id)?,
                population,
                &party_codes,
                "the net investment of each investor named is incomplete",
            ));
        }
        Ok(out)
    }
}

/// One party's cash in one entry and unit, for `graph.ponzi_motif`.
struct InvestorMovement {
    day: DateDay,
    vid: VId,
    party: VId,
    unit: u32,
    cash_in: i128,
    cash_out: i128,
    /// A leg in the same unit is on an Equity account or one holding the
    /// `investor_capital` role: a subscription or redemption of capital.
    capital: bool,
}

/// Per window and unit, for `graph.ponzi_motif`.
#[derive(Default)]
struct MotifWindow {
    new_money: i128,
    redemptions: i128,
    operating_in: i128,
    new_investors: BTreeSet<VId>,
    paid_investors: BTreeSet<VId>,
    new_entries: BTreeSet<VId>,
    redemption_entries: BTreeSet<VId>,
}

/// Registered window lengths (civil days) scanned by `graph.ponzi_motif` v2
/// (Naus 1965 / Kulldorff 1997; bead `fa-m35p`).
pub const PONZI_SCAN_LENGTHS: [u32; 5] = [7, 14, 30, 60, 90];
/// Maximum registered permutation shuffle count for `graph.ponzi_motif` v2.
pub const MAX_PONZI_SCAN_SHUFFLES: u32 = 9_999;

/// `graph.ponzi_motif` (plan §11.4, `FA-EVID-L65`, bead `fa-m35p`):
/// - Version 2: sliding two-pointer temporal scan statistic across registered
///   window lengths (up to `window_days`) over every event start date, with
///   deterministic SplitMix64 permutation correction over the book's calendar.
/// - Version 1 (retained for certificate replay): fixed end-to-end `window_days`
///   grid counted from each unit's first investor subscription.
pub struct PonziMotif {
    params: Params,
    version: u16,
}
procedure_boilerplate!(PonziMotif, "graph.ponzi_motif", 2);

#[derive(Clone, Copy)]
struct ScanSub {
    day: i64,
    first_sub: i64,
    amount: i128,
}

#[derive(Clone, Copy)]
struct ScanPayout {
    day: i64,
    first_sub: i64,
    amount: i128,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ScanCandidate {
    score: fa_money::wide::U256,
    coverage_bps: i128,
    length: u32,
    start: i64,
    new_money: i128,
    redemptions: i128,
    operating_in: i128,
}

impl ScanCandidate {
    fn beats(&self, other: &Self) -> bool {
        (
            self.score,
            self.coverage_bps,
            core::cmp::Reverse(self.length),
            self.new_money,
            core::cmp::Reverse(self.start),
        ) > (
            other.score,
            other.coverage_bps,
            core::cmp::Reverse(other.length),
            other.new_money,
            core::cmp::Reverse(other.start),
        )
    }
}

fn scan_window_lengths(window_days: u32) -> Vec<u32> {
    let mut lengths: Vec<u32> = PONZI_SCAN_LENGTHS
        .into_iter()
        .filter(|&len| len <= window_days)
        .collect();
    if !lengths.contains(&window_days) {
        lengths.push(window_days);
    }
    lengths.sort_unstable();
    lengths
}

fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn scan_shuffle_rng(scan_seed: u32, unit: u32, shuffle_idx: u32) -> u64 {
    let mut h = fgdb_crypto::Hasher::new();
    h.update(b"fa:ponzi-scan-shuffle:v2");
    h.update(&scan_seed.to_le_bytes());
    h.update(&unit.to_le_bytes());
    h.update(&shuffle_idx.to_le_bytes());
    let digest = h.finalize().0;
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(bytes)
}

fn scan_score(
    new_money: i128,
    redemptions: i128,
    calendar_span: u128,
    len: u32,
) -> Result<fa_money::wide::U256, LanternError> {
    let funded = u128::try_from(new_money.min(redemptions)).unwrap_or(0);
    let span_scaled = calendar_span
        .checked_mul(10_000)
        .ok_or(LanternError::Overflow("ponzi scan calendar span"))?;
    Ok(fa_money::wide::U256::from_product(funded, span_scaled)
        .checked_div_rem(fa_money::wide::U256::from_u128(u128::from(len)))
        .map_or(fa_money::wide::U256::ZERO, |(q, _)| q))
}

/// Exact two-pointer sliding scan over all event start dates and registered
/// window lengths (`O(lengths * (|subs| + |payouts| + |ops|))`), charging every
/// step to `work`.
#[allow(clippy::too_many_arguments)]
fn scan_best_window(
    subs: &[ScanSub],
    subs_by_first: &[usize],
    payouts: &[ScanPayout],
    payouts_by_first: &[usize],
    ops: &[(i64, i128)],
    lengths: &[u32],
    calendar_span: u128,
    min_coverage_bps: i128,
    work: &mut Meter<'_>,
) -> Result<Option<ScanCandidate>, LanternError> {
    if subs.is_empty() || payouts.is_empty() {
        return Ok(None);
    }

    // Distinct event start days in ascending order (merge of two sorted day lists).
    let mut starts: Vec<i64> = Vec::with_capacity(subs.len().saturating_add(payouts.len()));
    let mut si = 0usize;
    let mut pi = 0usize;
    while si < subs.len() || pi < payouts.len() {
        let next_day = match (subs.get(si), payouts.get(pi)) {
            (Some(s), Some(p)) if s.day <= p.day => {
                si += 1;
                s.day
            }
            (_, Some(p)) => {
                pi += 1;
                p.day
            }
            (Some(s), None) => {
                si += 1;
                s.day
            }
            (None, None) => break,
        };
        if starts.last().copied() != Some(next_day) {
            starts.push(next_day);
        }
    }

    let mut best: Option<ScanCandidate> = None;
    let mut sub_active = vec![false; subs.len()];
    let mut pay_earlier = vec![false; payouts.len()];
    let mut pay_in_win = vec![false; payouts.len()];

    for &len in lengths {
        sub_active.fill(false);
        pay_earlier.fill(false);
        pay_in_win.fill(false);

        let span = i64::from(len) - 1;
        let mut sub_r = 0usize;
        let mut sub_evict = 0usize;
        let mut running_new = 0i128;

        let mut pay_l = 0usize;
        let mut pay_r = 0usize;
        let mut pay_early_ptr = 0usize;
        let mut running_red = 0i128;

        let mut op_l = 0usize;
        let mut op_r = 0usize;
        let mut running_op = 0i128;

        for &start in &starts {
            work.compare(1)?;
            let end = start.saturating_add(span);

            // 1. Subscriptions: active iff `first_sub >= start && day <= end`.
            // Evict any subscription whose cohort start fell strictly before `start`.
            while sub_evict < subs_by_first.len() {
                let idx = subs_by_first[sub_evict];
                if subs[idx].first_sub < start {
                    work.compare(1)?;
                    if sub_active[idx] {
                        sub_active[idx] = false;
                        running_new = running_new
                            .checked_sub(subs[idx].amount)
                            .ok_or(LanternError::Overflow("scan new money sub"))?;
                    }
                    sub_evict += 1;
                } else {
                    break;
                }
            }
            // Admit subscriptions whose day is now <= end (provided first_sub >= start).
            while sub_r < subs.len() && subs[sub_r].day <= end {
                work.compare(1)?;
                if subs[sub_r].first_sub >= start {
                    sub_active[sub_r] = true;
                    running_new = amount_sum(running_new, subs[sub_r].amount, "scan new money")?;
                }
                sub_r += 1;
            }

            // 2. Payouts: counted iff `start <= day <= end && first_sub < start`.
            // Evict payouts whose day fell strictly before `start`.
            while pay_l < payouts.len() && payouts[pay_l].day < start {
                work.compare(1)?;
                if pay_in_win[pay_l] {
                    pay_in_win[pay_l] = false;
                    if pay_earlier[pay_l] {
                        running_red = running_red
                            .checked_sub(payouts[pay_l].amount)
                            .ok_or(LanternError::Overflow("scan redemptions sub"))?;
                    }
                }
                pay_l += 1;
            }
            // Mark payouts whose investor first subscribed strictly before `start`.
            while pay_early_ptr < payouts_by_first.len() {
                let idx = payouts_by_first[pay_early_ptr];
                if payouts[idx].first_sub < start {
                    work.compare(1)?;
                    if !pay_earlier[idx] {
                        pay_earlier[idx] = true;
                        if pay_in_win[idx] {
                            running_red =
                                amount_sum(running_red, payouts[idx].amount, "scan redemptions")?;
                        }
                    }
                    pay_early_ptr += 1;
                } else {
                    break;
                }
            }
            // Admit payouts entering `[start, end]`.
            while pay_r < payouts.len() && payouts[pay_r].day <= end {
                work.compare(1)?;
                if payouts[pay_r].day >= start {
                    pay_in_win[pay_r] = true;
                    if pay_earlier[pay_r] {
                        running_red =
                            amount_sum(running_red, payouts[pay_r].amount, "scan redemptions")?;
                    }
                }
                pay_r += 1;
            }

            // 3. Operating cash inflows inside `[start, end]`.
            while op_l < op_r && ops[op_l].0 < start {
                running_op = running_op
                    .checked_sub(ops[op_l].1)
                    .ok_or(LanternError::Overflow("scan operating sub"))?;
                op_l += 1;
            }
            while op_r < ops.len() && ops[op_r].0 <= end {
                if ops[op_r].0 >= start {
                    running_op = amount_sum(running_op, ops[op_r].1, "scan operating in")?;
                } else {
                    op_l = op_r + 1;
                }
                op_r += 1;
            }

            if running_new > 0 && running_red > 0 {
                let coverage_bps = amount_share_bps(running_new, running_red, "scan coverage")?;
                if coverage_bps >= min_coverage_bps {
                    let cand = ScanCandidate {
                        score: scan_score(running_new, running_red, calendar_span, len)?,
                        coverage_bps,
                        length: len,
                        start,
                        new_money: running_new,
                        redemptions: running_red,
                        operating_in: running_op,
                    };
                    if best.as_ref().is_none_or(|cur| cand.beats(cur)) {
                        best = Some(cand);
                    }
                }
            }
        }
    }

    Ok(best)
}

impl Procedure for PonziMotif {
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
        let window_days = self.params.get_u32("window_days")?;
        if window_days == 0 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "window_days".into(),
                message: "must be >= 1".into(),
            });
        }
        let min_coverage_bps = i128::from(self.params.get_u32("min_coverage_bps")?);
        if min_coverage_bps == 0 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "min_coverage_bps".into(),
                message: "must be >= 1".into(),
            });
        }
        let (scan_shuffles, scan_seed) = if self.version >= 2 {
            let shuffles = self.params.get_u32("scan_shuffles")?;
            if shuffles == 0 || shuffles > MAX_PONZI_SCAN_SHUFFLES {
                return Err(LanternError::Parameter {
                    procedure: Self::ID.into(),
                    name: "scan_shuffles".into(),
                    message: format!("must be in 1..={MAX_PONZI_SCAN_SHUFFLES}"),
                });
            }
            let seed = self.params.get_u32("scan_seed")?;
            (shuffles, seed)
        } else {
            (0, 0)
        };

        let cash = snapshot.required_role(Self::ID, "cash")?;
        let investor_capital = snapshot.role_accounts(Self::ID, "investor_capital")?;
        let (pval_to_party, party_codes) = party_lookup_tables(snapshot);
        let mut live = snapshot.live_postings_through(snapshot.coordinate.effective_through)?;
        live.sort_by_key(|e| (e.entry.proposal.effective_date, e.vid));

        // Cash in and out per entry and unit; an entry naming exactly one
        // known party attributes its cash to that party, and cash in that is
        // not a capital movement is the book's operating inflow.
        let mut movements: Vec<InvestorMovement> = Vec::new();
        let mut operating: Vec<(DateDay, u32, i128)> = Vec::new();
        let mut book_min_day: Option<i64> = None;
        let mut book_max_day: Option<i64> = None;
        for e in &live {
            work.entry()?;
            let eday = i64::from(e.entry.proposal.effective_date.0);
            book_min_day = Some(book_min_day.map_or(eday, |cur| cur.min(eday)));
            book_max_day = Some(book_max_day.map_or(eday, |cur| cur.max(eday)));
            let mut parties: BTreeSet<VId> = BTreeSet::new();
            let mut by_unit: BTreeMap<u32, (i128, i128, bool)> = BTreeMap::new();
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                for &(dimension, value) in &leg.dimension_set {
                    if dimension == fa_model::PARTY_DIMENSION
                        && let Some(&party) = pval_to_party.get(&value)
                    {
                        parties.insert(party);
                    }
                }
                let slot = by_unit.entry(leg.amount.unit.0).or_default();
                let magnitude = amount_magnitude(leg.amount.mantissa, "leg magnitude")?;
                if cash.contains(&leg.account_ref) {
                    match leg.side {
                        Side::Debit => slot.0 = amount_sum(slot.0, magnitude, "motif cash in")?,
                        Side::Credit => slot.1 = amount_sum(slot.1, magnitude, "motif cash out")?,
                    }
                } else if investor_capital.contains(&leg.account_ref)
                    || snapshot
                        .accounts
                        .get(&leg.account_ref)
                        .is_some_and(|account| {
                            AccountType(account.account_type) == AccountType::EQUITY
                        })
                {
                    slot.2 = true;
                }
            }
            let party = (parties.len() == 1)
                .then(|| parties.first().copied())
                .flatten();
            for (unit, (cash_in, cash_out, capital)) in by_unit {
                if cash_in == 0 && cash_out == 0 {
                    continue;
                }
                if !capital && cash_in > 0 {
                    operating.push((e.entry.proposal.effective_date, unit, cash_in));
                }
                if let Some(party) = party {
                    movements.push(InvestorMovement {
                        day: e.entry.proposal.effective_date,
                        vid: e.vid,
                        party,
                        unit,
                        cash_in,
                        cash_out,
                        capital,
                    });
                }
            }
        }

        // An investor subscribed capital; its cohort starts at its first subscription.
        let mut first: BTreeMap<(VId, u32), DateDay> = BTreeMap::new();
        for m in movements.iter().filter(|m| m.capital && m.cash_in > 0) {
            first
                .entry((m.party, m.unit))
                .and_modify(|day| *day = (*day).min(m.day))
                .or_insert(m.day);
        }
        let population = movements.len() as u64;

        let code = |party: &VId| {
            party_codes
                .get(party)
                .cloned()
                .unwrap_or_else(|| format!("{:032x}", party.0))
        };

        // ---- Retained Version 1: fixed window_days grid from each unit's first subscription ----
        if self.version == 1 {
            let window = i64::from(window_days);
            let mut start: BTreeMap<u32, DateDay> = BTreeMap::new();
            for (&(_, unit), &day) in &first {
                start
                    .entry(unit)
                    .and_modify(|d| *d = (*d).min(day))
                    .or_insert(day);
            }
            let window_of = |unit: u32, day: DateDay| -> Option<i64> {
                let origin = *start.get(&unit)?;
                (day >= origin).then(|| (i64::from(day.0) - i64::from(origin.0)) / window)
            };

            let mut windows: BTreeMap<(u32, i64), MotifWindow> = BTreeMap::new();
            for m in &movements {
                work.compare(1)?;
                let Some(&joined) = first.get(&(m.party, m.unit)) else {
                    continue;
                };
                let (Some(k), Some(cohort)) = (window_of(m.unit, m.day), window_of(m.unit, joined))
                else {
                    continue;
                };
                let w = windows.entry((m.unit, k)).or_default();
                if m.capital && m.cash_in > 0 && cohort == k {
                    w.new_money = amount_sum(w.new_money, m.cash_in, "motif new money")?;
                    w.new_investors.insert(m.party);
                    w.new_entries.insert(m.vid);
                }
                if m.cash_out > 0 && cohort < k {
                    w.redemptions = amount_sum(w.redemptions, m.cash_out, "motif redemptions")?;
                    w.paid_investors.insert(m.party);
                    w.redemption_entries.insert(m.vid);
                }
            }
            for &(day, unit, cash_in) in &operating {
                work.compare(1)?;
                if let Some(k) = window_of(unit, day)
                    && let Some(w) = windows.get_mut(&(unit, k))
                {
                    w.operating_in = amount_sum(w.operating_in, cash_in, "motif operating in")?;
                }
            }

            let mut out = Vec::new();
            for ((unit, k), w) in windows {
                work.compare(1)?;
                if w.redemptions == 0 || w.new_money == 0 {
                    continue;
                }
                let coverage = amount_share_bps(w.new_money, w.redemptions, "motif coverage")?;
                if coverage < min_coverage_bps {
                    continue;
                }
                let severity = if w.operating_in < w.redemptions {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let origin = start.get(&unit).copied().unwrap_or(DateDay(0));
                let from_wide = i64::from(origin.0) + k * window;
                let from = DateDay(
                    i32::try_from(from_wide)
                        .map_err(|_| LanternError::Overflow("motif window start"))?,
                );
                let through = DateDay(i32::try_from(from_wide + window - 1).unwrap_or(i32::MAX));
                let mut cites: Vec<Cite> = w
                    .redemption_entries
                    .iter()
                    .copied()
                    .map(Cite::Entry)
                    .collect();
                for vid in &w.new_entries {
                    if cites.len() < MAX_CITES && !w.redemption_entries.contains(vid) {
                        cites.push(Cite::Entry(*vid));
                    }
                }
                cites.truncate(MAX_CITES);
                let joined: Vec<String> = w.new_investors.iter().map(code).collect();
                let paid: Vec<String> = w.paid_investors.iter().map(code).collect();
                let tail = if severity == Severity::High {
                    ", less than the redemptions"
                } else {
                    ""
                };
                let p1 = format!("window {k} ({from}..={through}, unit {unit}): new investors [");
                let p2 = format!("] paid in {}; earlier investors [", w.new_money);
                let p3 = format!(
                    "] received {}; new money is {coverage} bps of those redemptions (min {min_coverage_bps}); operating cash in {}{tail}",
                    w.redemptions, w.operating_in
                );
                let rem = crate::MAX_NARRATIVE_BYTES.saturating_sub(p1.len() + p2.len() + p3.len());
                let paid_full = paid
                    .iter()
                    .map(String::len)
                    .fold(0usize, usize::saturating_add)
                    .saturating_add(2usize.saturating_mul(paid.len().saturating_sub(1)));
                let joined_budget = rem.saturating_sub(paid_full.min(rem / 2));
                let joined_text = crate::bounded_list(&joined, ", ", joined_budget);
                let paid_budget = rem.saturating_sub(joined_text.len());
                let paid_text = crate::bounded_list(&paid, ", ", paid_budget);
                let mut f = finding(
                    Self::ID,
                    severity,
                    Statistic {
                        name: "new_money_to_redemptions_bps".into(),
                        value: coverage,
                        scale: 0,
                        population,
                    },
                    cites,
                    format!("{p1}{joined_text}{p2}{paid_text}{p3}"),
                );
                f.version = 1;
                out.push(f);
            }
            return Ok(out);
        }

        // ---- Version 2: Naus (1965) / Kulldorff (1997) sliding scan statistic ----
        let (Some(cal_min), Some(cal_max)) = (book_min_day, book_max_day) else {
            return Ok(Vec::new());
        };
        let calendar_span_i64 = cal_max.saturating_sub(cal_min).saturating_add(1).max(1);
        let calendar_span = u128::try_from(calendar_span_i64).unwrap_or(1);
        let lengths = scan_window_lengths(window_days);

        let mut units: BTreeSet<u32> = BTreeSet::new();
        for &(_, u) in first.keys() {
            units.insert(u);
        }

        let mut out = Vec::new();
        for unit in units {
            let mut subs: Vec<ScanSub> = Vec::new();
            let mut payouts: Vec<ScanPayout> = Vec::new();
            for m in movements.iter().filter(|m| m.unit == unit) {
                let Some(&joined) = first.get(&(m.party, unit)) else {
                    continue;
                };
                let mday = i64::from(m.day.0);
                let jday = i64::from(joined.0);
                if m.capital && m.cash_in > 0 {
                    subs.push(ScanSub {
                        day: mday,
                        first_sub: jday,
                        amount: m.cash_in,
                    });
                }
                if m.cash_out > 0 {
                    payouts.push(ScanPayout {
                        day: mday,
                        first_sub: jday,
                        amount: m.cash_out,
                    });
                }
            }
            if subs.is_empty() || payouts.is_empty() {
                continue;
            }
            subs.sort_by_key(|s| s.day);
            payouts.sort_by_key(|p| p.day);

            let mut subs_by_first: Vec<usize> = (0..subs.len()).collect();
            subs_by_first.sort_by_key(|&i| subs[i].first_sub);

            let mut payouts_by_first: Vec<usize> = (0..payouts.len()).collect();
            payouts_by_first.sort_by_key(|&i| payouts[i].first_sub);

            let mut ops: Vec<(i64, i128)> = operating
                .iter()
                .filter(|&&(_, u, _)| u == unit)
                .map(|&(d, _, amt)| (i64::from(d.0), amt))
                .collect();
            ops.sort_by_key(|&(d, _)| d);

            let Some(best) = scan_best_window(
                &subs,
                &subs_by_first,
                &payouts,
                &payouts_by_first,
                &ops,
                &lengths,
                calendar_span,
                min_coverage_bps,
                work,
            )?
            else {
                continue;
            };

            // Multiple-window correction: shuffle each payout date uniformly
            // over its feasible post-subscription calendar [first_sub + 1, cal_max]
            // with recorded scan_seed. Drawing dates at or before `first_sub`
            // would create impossible pre-subscription redemptions that no
            // window can count and would bias the permutation p-value downward.
            let mut exceedances: u32 = 0;
            let mut shuffled_payouts: Vec<ScanPayout> = Vec::with_capacity(payouts.len());
            let mut shuffled_by_first: Vec<usize> = Vec::with_capacity(payouts.len());
            for s_idx in 0..scan_shuffles {
                let mut rng = scan_shuffle_rng(scan_seed, unit, s_idx);
                shuffled_payouts.clear();
                for p in &payouts {
                    let eligible_lo = p.first_sub.saturating_add(1).clamp(cal_min, cal_max);
                    let eligible_span = u64::try_from(cal_max.saturating_sub(eligible_lo))
                        .unwrap_or(0)
                        .saturating_add(1);
                    let offset = splitmix64_next(&mut rng)
                        .checked_rem(eligible_span)
                        .unwrap_or(0);
                    let new_day = eligible_lo.saturating_add(i64::try_from(offset).unwrap_or(0));
                    shuffled_payouts.push(ScanPayout {
                        day: new_day,
                        first_sub: p.first_sub,
                        amount: p.amount,
                    });
                }
                shuffled_payouts.sort_by_key(|p| p.day);
                shuffled_by_first.clear();
                shuffled_by_first.extend(0..shuffled_payouts.len());
                shuffled_by_first.sort_by_key(|&i| shuffled_payouts[i].first_sub);

                if let Some(shuf_best) = scan_best_window(
                    &subs,
                    &subs_by_first,
                    &shuffled_payouts,
                    &shuffled_by_first,
                    &ops,
                    &lengths,
                    calendar_span,
                    min_coverage_bps,
                    work,
                )? && shuf_best.score >= best.score
                {
                    exceedances = exceedances.saturating_add(1);
                }
            }
            let p_bps = u64::from(exceedances)
                .saturating_add(1)
                .saturating_mul(10_000)
                .checked_div(u64::from(scan_shuffles).saturating_add(1))
                .unwrap_or(10_000);

            // Reconstruct exact citations and investor sets for the winning window.
            let win_end = best.start.saturating_add(i64::from(best.length) - 1);
            let mut new_investors: BTreeSet<VId> = BTreeSet::new();
            let mut paid_investors: BTreeSet<VId> = BTreeSet::new();
            let mut new_entries: BTreeSet<VId> = BTreeSet::new();
            let mut redemption_entries: BTreeSet<VId> = BTreeSet::new();
            for m in movements.iter().filter(|m| m.unit == unit) {
                let Some(&joined) = first.get(&(m.party, unit)) else {
                    continue;
                };
                let mday = i64::from(m.day.0);
                let jday = i64::from(joined.0);
                if mday >= best.start && mday <= win_end {
                    if m.capital && m.cash_in > 0 && jday >= best.start {
                        new_investors.insert(m.party);
                        new_entries.insert(m.vid);
                    }
                    if m.cash_out > 0 && jday < best.start {
                        paid_investors.insert(m.party);
                        redemption_entries.insert(m.vid);
                    }
                }
            }

            let severity = if best.operating_in < best.redemptions {
                Severity::High
            } else {
                Severity::Medium
            };
            let from = DateDay(
                i32::try_from(best.start)
                    .map_err(|_| LanternError::Overflow("scan window start"))?,
            );
            let through = DateDay(i32::try_from(win_end).unwrap_or(i32::MAX));
            let mut cites: Vec<Cite> = redemption_entries
                .iter()
                .copied()
                .map(Cite::Entry)
                .collect();
            for vid in &new_entries {
                if cites.len() < MAX_CITES && !redemption_entries.contains(vid) {
                    cites.push(Cite::Entry(*vid));
                }
            }
            cites.truncate(MAX_CITES);

            let joined: Vec<String> = new_investors.iter().map(code).collect();
            let paid: Vec<String> = paid_investors.iter().map(code).collect();
            let tail = if severity == Severity::High {
                ", less than payouts"
            } else {
                ""
            };
            let p1 = format!(
                "scan window ({from}..={through}, length {}d, unit {unit}): new investors [",
                best.length
            );
            let p2 = format!("] paid in {}; earlier investors [", best.new_money);
            let p3 = format!(
                "] received {}; ratio {} bps (min {min_coverage_bps}); operating cash in {}{tail}; scan correction {exceedances}/{scan_shuffles} shuffles >= observed (p={p_bps} bps, seed={scan_seed})",
                best.redemptions, best.coverage_bps, best.operating_in
            );
            let rem = crate::MAX_NARRATIVE_BYTES.saturating_sub(p1.len() + p2.len() + p3.len());
            let paid_full = paid
                .iter()
                .map(String::len)
                .fold(0usize, usize::saturating_add)
                .saturating_add(2usize.saturating_mul(paid.len().saturating_sub(1)));
            let joined_budget = rem.saturating_sub(paid_full.min(rem / 2));
            let joined_text = crate::bounded_list(&joined, ", ", joined_budget);
            let paid_budget = rem.saturating_sub(joined_text.len());
            let paid_text = crate::bounded_list(&paid, ", ", paid_budget);

            let mut f = finding(
                Self::ID,
                severity,
                Statistic {
                    name: "new_money_to_redemptions_bps".into(),
                    value: best.coverage_bps,
                    scale: 0,
                    population,
                },
                cites,
                format!("{p1}{joined_text}{p2}{paid_text}{p3}"),
            );
            f.version = self.version;
            out.push(f);
        }
        Ok(out)
    }

    fn coverage_limits(&self, snapshot: &Snapshot, _book: &BookContext) -> Vec<String> {
        let Ok(window_days) = self.params.get_u32("window_days") else {
            return Vec::new();
        };
        if window_days == 0 {
            return Vec::new();
        }
        let Ok(cash) = snapshot.required_role(Self::ID, "cash") else {
            return Vec::new();
        };
        let Ok(investor_capital) = snapshot.role_accounts(Self::ID, "investor_capital") else {
            return Vec::new();
        };
        let (pval_to_party, _) = party_lookup_tables(snapshot);
        let Ok(live) = snapshot.live_postings_through(snapshot.coordinate.effective_through) else {
            return Vec::new();
        };
        let mut earliest: Option<DateDay> = None;
        for e in &live {
            let mut parties: BTreeSet<VId> = BTreeSet::new();
            let mut has_cash_in = false;
            let mut has_capital = false;
            for leg in &e.entry.proposal.legs {
                for &(dimension, value) in &leg.dimension_set {
                    if dimension == fa_model::PARTY_DIMENSION
                        && let Some(&party) = pval_to_party.get(&value)
                    {
                        parties.insert(party);
                    }
                }
                if cash.contains(&leg.account_ref)
                    && leg.side == Side::Debit
                    && leg.amount.mantissa > 0
                {
                    has_cash_in = true;
                } else if investor_capital.contains(&leg.account_ref)
                    || snapshot
                        .accounts
                        .get(&leg.account_ref)
                        .is_some_and(|account| {
                            AccountType(account.account_type) == AccountType::EQUITY
                        })
                {
                    has_capital = true;
                }
            }
            if parties.len() == 1 && has_cash_in && has_capital {
                let d = e.entry.proposal.effective_date;
                earliest = Some(earliest.map_or(d, |cur| cur.min(d)));
            }
        }
        if self.version == 1 {
            match earliest {
                Some(origin) => vec![format!(
                    "windows of {window_days} days counted from {origin} only"
                )],
                None => vec![format!(
                    "fixed {window_days}-day windows; no investor capital subscription was recorded"
                )],
            }
        } else {
            let lengths = scan_window_lengths(window_days);
            let shuffles = self.params.get_u32("scan_shuffles").unwrap_or(199);
            match earliest {
                Some(origin) => vec![format!(
                    "sliding scan windows {:?} days (max {window_days} days) from {origin} with {shuffles} permutation shuffles",
                    lengths
                )],
                None => vec![format!(
                    "sliding scan windows {:?} days; no investor capital subscription was recorded",
                    lengths
                )],
            }
        }
    }
}

/// `distribution.rising_tide` (plan §11.5, `FA-EVID-L57`):
/// Rising-tide receivership distribution (*SEC v. Huber*, 702 F.3d 903).
/// Equalizes cumulative recovery rates `(cash_out + distribution) / cash_in`
/// across net-loser investors up to the exact rational water level supported
/// by the distributable pool under `LargestRemainder`.
/// Version 3 reads investor cash attributed through each investor's own
/// legs ([`collect_investor_positions`], fa-6l8g); a unit holding cash that no
/// one investor's legs account for reports `unresolved_attribution` and no
/// schedule.
pub struct DistributionRisingTide {
    params: Params,
}
procedure_boilerplate!(DistributionRisingTide, "distribution.rising_tide");

impl Procedure for DistributionRisingTide {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        4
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
        let explicit_pool = self.params.get("distributable_pool")?;
        if explicit_pool < 0 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "distributable_pool".into(),
                message: "must be >= 0".into(),
            });
        }

        let InvestorPopulation {
            positions: investors,
            cash_by_unit,
            population,
            unresolved,
        } = collect_investor_positions(Self::ID, snapshot, work, false)?;
        let mut by_unit: BTreeMap<u32, Vec<InvestorPosition>> = BTreeMap::new();
        for pos in investors {
            if pos.cash_in > pos.cash_out {
                by_unit.entry(pos.unit_id).or_default().push(pos);
            }
        }

        // A unit holding cash that no one investor's own legs account for
        // has no complete claims to distribute over (fa-6l8g): it reports
        // that instead of a schedule.
        let mut out = Vec::new();
        let (_, party_codes) = party_lookup_tables(snapshot);
        for (unit_id, u) in &unresolved {
            out.push(u.finding(
                Self::ID,
                crate::unit_scale(book, *unit_id)?,
                population,
                &party_codes,
                "no distribution is computed for this unit until it is attributed",
            ));
        }
        for (unit_id, mut losers) in by_unit {
            work.compare(1)?;
            if losers.is_empty() || unresolved.contains_key(&unit_id) {
                continue;
            }
            // Sort ascending by pre-receivership recovery ratio w_i / p_i via exact
            // cross-multiplication (cash_in > cash_out >= 0 for a net loser).
            losers.sort_by(|a, b| {
                ratio_cmp(
                    a.cash_out.unsigned_abs(),
                    a.cash_in.unsigned_abs(),
                    b.cash_out.unsigned_abs(),
                    b.cash_in.unsigned_abs(),
                )
                .then_with(|| a.first_entry_vid.cmp(&b.first_entry_vid))
            });

            let total_unrecovered = unrecovered_total(&losers, "rising_tide unrecovered")?;
            let raw_pool = if explicit_pool > 0 {
                explicit_pool
            } else {
                cash_by_unit.get(&unit_id).copied().unwrap_or(0).max(0)
            };
            let pool_eff = raw_pool.min(total_unrecovered);
            if pool_eff <= 0 {
                continue;
            }

            // Find the active prefix 0..k whose recovery rate is raised to the water level
            let mut k = 0usize;
            let mut p_sum = 0i128;
            let mut w_sum = 0i128;
            for (idx, pos) in losers.iter().enumerate() {
                if idx > 0 {
                    // Pool needed to raise 0..idx to pos's recovery rate w_idx / p_idx:
                    // need = (w_idx * p_sum - p_idx * w_sum) / p_idx, nonnegative
                    // because the losers are sorted by that rate.
                    let need_num = wide_product(pos.cash_out, p_sum, "rising_tide need_num")?
                        .checked_sub(wide_product(pos.cash_in, w_sum, "rising_tide need_sub")?)
                        .ok_or(LanternError::Overflow("rising_tide need diff"))?;
                    let cap_num = wide_product(pool_eff, pos.cash_in, "rising_tide cap_num")?;
                    if need_num >= cap_num {
                        break;
                    }
                }
                p_sum = p_sum
                    .checked_add(pos.cash_in)
                    .ok_or(LanternError::Overflow("rising_tide p_sum"))?;
                w_sum = w_sum
                    .checked_add(pos.cash_out)
                    .ok_or(LanternError::Overflow("rising_tide w_sum"))?;
                k = idx + 1;
            }

            // Every active investor sits at or below the water level
            // (pool + w_sum) / p_sum, so each numerator is nonnegative.
            let level = amount_sum(pool_eff, w_sum, "rising_tide water level")?;
            let mut numerators = Vec::with_capacity(k);
            let mut tie_breaks = Vec::with_capacity(k);
            for pos in losers.iter().take(k) {
                let num = wide_product(level, pos.cash_in, "rising_tide numerator")?
                    .checked_sub(wide_product(
                        p_sum,
                        pos.cash_out,
                        "rising_tide numerator sub",
                    )?)
                    .ok_or(LanternError::Overflow("rising_tide numerator diff"))?;
                numerators.push(num);
                tie_breaks.push(pos.first_entry_vid);
            }
            let active_allocs = largest_remainder(pool_eff, &numerators, p_sum, &tie_breaks)?;
            let water_bps = amount_share_bps(level, p_sum, "rising_tide water_bps")?;
            let scale = crate::unit_scale(book, unit_id)?;

            for (idx, pos) in losers.into_iter().enumerate() {
                let dist = active_allocs.get(idx).copied().unwrap_or(0);
                let mut cites: Vec<Cite> = pos.accounts.into_iter().map(Cite::Account).collect();
                for evid in pos.entries {
                    if cites.len() < MAX_CITES {
                        cites.push(Cite::Entry(evid));
                    }
                }
                cites.truncate(MAX_CITES);
                let severity = if dist > 0 {
                    Severity::Medium
                } else {
                    Severity::Info
                };
                out.push(finding(
                    Self::ID,
                    severity,
                    Statistic {
                        name: "rising_tide_distribution".into(),
                        value: dist,
                        scale,
                        population: population.max(1),
                    },
                    cites,
                    format!(
                        "investor {}: principal={}, prior_withdrawals={}, rising_tide_distribution={dist} (water_level_bps={water_bps})",
                        pos.party_code, pos.cash_in, pos.cash_out
                    ),
                ));
            }
        }
        Ok(out)
    }
}

/// `distribution.pro_rata` (plan §11.5, `FA-EVID-L58`):
/// *Cunningham v. Brown* pro-rata receivership distribution. Allocates the
/// distributable pool across net-loser investors in exact proportion to their
/// net unrecovered principal (`cash_in - cash_out`) under `LargestRemainder`.
/// Version 3 reads investor cash attributed through each investor's own
/// legs ([`collect_investor_positions`], fa-6l8g); a unit holding cash that no
/// one investor's legs account for reports `unresolved_attribution` and no
/// schedule.
pub struct DistributionProRata {
    params: Params,
}
procedure_boilerplate!(DistributionProRata, "distribution.pro_rata");

impl Procedure for DistributionProRata {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        4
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
        let explicit_pool = self.params.get("distributable_pool")?;
        if explicit_pool < 0 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "distributable_pool".into(),
                message: "must be >= 0".into(),
            });
        }

        let InvestorPopulation {
            positions: investors,
            cash_by_unit,
            population,
            unresolved,
        } = collect_investor_positions(Self::ID, snapshot, work, false)?;
        let mut by_unit: BTreeMap<u32, Vec<InvestorPosition>> = BTreeMap::new();
        for pos in investors {
            if pos.cash_in > pos.cash_out {
                by_unit.entry(pos.unit_id).or_default().push(pos);
            }
        }

        // A unit holding cash that no one investor's own legs account for
        // has no complete claims to distribute over (fa-6l8g): it reports
        // that instead of a schedule.
        let mut out = Vec::new();
        let (_, party_codes) = party_lookup_tables(snapshot);
        for (unit_id, u) in &unresolved {
            out.push(u.finding(
                Self::ID,
                crate::unit_scale(book, *unit_id)?,
                population,
                &party_codes,
                "no distribution is computed for this unit until it is attributed",
            ));
        }
        for (unit_id, mut losers) in by_unit {
            work.compare(1)?;
            if losers.is_empty() || unresolved.contains_key(&unit_id) {
                continue;
            }
            losers.sort_by_key(|p| (p.first_entry_vid, p.party_vid));

            let total_unrecovered = unrecovered_total(&losers, "pro_rata unrecovered")?;
            let raw_pool = if explicit_pool > 0 {
                explicit_pool
            } else {
                cash_by_unit.get(&unit_id).copied().unwrap_or(0).max(0)
            };
            let pool_eff = raw_pool.min(total_unrecovered);
            if pool_eff <= 0 {
                continue;
            }

            let mut numerators = Vec::with_capacity(losers.len());
            let mut tie_breaks = Vec::with_capacity(losers.len());
            for pos in &losers {
                let claim = amount_difference(pos.cash_in, pos.cash_out, "pro_rata claim")?;
                numerators.push(wide_product(pool_eff, claim, "pro_rata numerator")?);
                tie_breaks.push(pos.first_entry_vid);
            }
            let allocs = largest_remainder(pool_eff, &numerators, total_unrecovered, &tie_breaks)?;
            let scale = crate::unit_scale(book, unit_id)?;

            for (pos, dist) in losers.into_iter().zip(allocs) {
                let claim = amount_difference(pos.cash_in, pos.cash_out, "pro_rata claim")?;
                let mut cites: Vec<Cite> = pos.accounts.into_iter().map(Cite::Account).collect();
                for evid in pos.entries {
                    if cites.len() < MAX_CITES {
                        cites.push(Cite::Entry(evid));
                    }
                }
                cites.truncate(MAX_CITES);
                out.push(finding(
                    Self::ID,
                    Severity::Medium,
                    Statistic {
                        name: "pro_rata_distribution".into(),
                        value: dist,
                        scale,
                        population: population.max(1),
                    },
                    cites,
                    format!(
                        "investor {}: principal={}, prior_withdrawals={}, net_claim={claim}, pro_rata_distribution={dist}",
                        pos.party_code, pos.cash_in, pos.cash_out
                    ),
                ));
            }
        }
        Ok(out)
    }
}

/// `damages.attested_baseline` (`FA-EVID-L59`): each `RegisterEquals` claim
/// compared to the gross activity of its exact entity cell and as-of day.
/// Cells with no applicable attestation separately compare live postings to
/// their original, pre-supersession lineage baseline. Version 2 preserves
/// distinct claims, entities and effective cutoffs instead of overwriting
/// one attestation with another or netting away attested gross activity.
/// Not plan §11.6's `damages.but_for`, which is the certified delta
/// between a counterfactual scenario and trunk: `fa scenario diff --certify`,
/// and [`compute_scenario_but_for_damages`] over two snapshots.
pub struct DamagesAttestedBaseline {
    params: Params,
}
procedure_boilerplate!(DamagesAttestedBaseline, "damages.attested_baseline");

impl Procedure for DamagesAttestedBaseline {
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
        let through = snapshot.coordinate.effective_through;
        let scope = register_claim::CellScope::new(snapshot);
        let posted = register_claim::PostedFold::read(snapshot, &scope, work)?;
        let mut live = snapshot.live_postings_through(through)?;
        live.sort_by_key(|e| e.vid);
        let population = (live.len() + snapshot.attestations.len()).max(1) as u64;
        let mut out = Vec::new();

        // An attestation is one immutable baseline, not a last-writer-wins
        // value for the entire account. Compare at the claim's own cutoff.
        let mut attested_cells = BTreeSet::new();
        for (attestation, att) in &snapshot.attestations {
            work.compare(1)?;
            let AttestationClaim::RegisterEquals(claim) = &att.attestation.claim else {
                continue;
            };
            if through.is_some_and(|day| claim.as_of_effective > day) {
                continue;
            }
            let key = scope.claim_key(Self::ID, *attestation, claim)?;
            let cell = posted.at(&key, claim.as_of_effective, work)?;
            let actual_net = cell.net();
            attested_cells.insert(key.clone());
            if actual_net == claim.mantissa {
                continue;
            }
            let delta = reconciliation_arithmetic::discrepancy(actual_net, claim.mantissa)
                .ok_or(LanternError::Overflow("damages.attested_baseline delta"))?;
            let cites = register_claim::cites(
                Self::ID,
                snapshot,
                &key,
                Some(*attestation),
                cell.entries(work)?,
            )?;
            let code = snapshot
                .accounts
                .get(&key.account)
                .map_or("?", |a| a.code.as_str());
            out.push(finding(
                Self::ID,
                Severity::High,
                Statistic {
                    name: "attested_baseline_delta".into(),
                    value: delta,
                    scale: crate::unit_scale(book, key.unit_id)?,
                    population,
                },
                cites,
                format!(
                    "account {code} period {} unit {} entity {} as_of_effective={}: baseline=RegisterEquals at sequence {}, actual_gross_net={actual_net}, attested_net={}, baseline_delta={delta}; the original evaluated prefix is not re-executed",
                    key.period, key.unit_id, scope.entity_name(key.entity),
                    claim.as_of_effective.0, claim.evaluated_known_at.0, claim.mantissa
                ),
            ));
        }

        // A closing claim (fa-doxv) is the baseline of the account's whole
        // history through its day, so of every period that ends by then.
        let mut closed_through: BTreeMap<(VId, UnitId, Option<VId>), DateDay> = BTreeMap::new();
        let balances = register_claim::ClosingFold::read(snapshot, book, &scope, work)?;
        if let Some(balances) = &balances {
            for (attestation, claim) in closing_claims(snapshot, through) {
                let at = balances.at(&scope, Self::ID, attestation, claim, work)?;
                let day = closed_through
                    .entry((claim.account, at.unit, at.entity))
                    .or_insert(claim.as_of_effective);
                *day = (*day).max(claim.as_of_effective);
                if at.net == at.claimed {
                    continue;
                }
                let delta = reconciliation_arithmetic::discrepancy(at.net, at.claimed)
                    .ok_or(LanternError::Overflow("damages.attested_baseline delta"))?;
                let cites = register_claim::cites(
                    Self::ID,
                    snapshot,
                    &at.key(snapshot, claim),
                    Some(attestation),
                    at.later(claim.evaluated_known_at, work)?,
                )?;
                let code = snapshot
                    .accounts
                    .get(&claim.account)
                    .map_or("?", |a| a.code.as_str());
                out.push(finding(
                    Self::ID,
                    Severity::High,
                    Statistic {
                        name: "attested_baseline_delta".into(),
                        value: delta,
                        scale: crate::unit_scale(book, at.unit.0)?,
                        population,
                    },
                    cites,
                    format!(
                        "account {code} unit {} entity {} at the end of {}: baseline=ClosingBalance at sequence {}, actual_balance={}, attested_balance={}, baseline_delta={delta}; the original evaluated prefix is not re-executed",
                        at.unit.0,
                        scope.entity_name(at.entity),
                        claim.as_of_effective,
                        claim.evaluated_known_at.0,
                        at.net,
                        at.claimed
                    ),
                ));
            }
        }
        let has_closing_baseline = |key: &register_claim::CellKey| {
            let Some(balances) = &balances else {
                return Ok(false);
            };
            let unit = balances.latest_of(UnitId(key.unit_id))?;
            Ok::<_, LanternError>(
                closed_through
                    .get(&(key.account, unit, key.entity))
                    .zip(snapshot.periods.get(&key.period))
                    .is_some_and(|(day, period)| period.end.0.saturating_sub(1) <= day.0),
            )
        };

        // Preserve the original-lineage fallback as a different comparison:
        // live and original folds share the report cutoff and exact entity.
        // It applies only where no selected attestation supplies a baseline.
        type CellFold = BTreeMap<register_claim::CellKey, (i128, BTreeSet<VId>)>;
        let mut actual_fold = CellFold::new();
        for e in &live {
            work.entry()?;
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                let signed = signed_leg(leg.side, leg.amount.mantissa)?;
                let cell = actual_fold
                    .entry(scope.leg_key(&e.period, leg))
                    .or_default();
                cell.0 = cell.0.checked_add(signed).ok_or(LanternError::Overflow(
                    "damages.attested_baseline actual fold",
                ))?;
                cell.1.insert(e.vid);
            }
        }

        let live_vids: BTreeSet<VId> = live.iter().map(|e| e.vid).collect();
        let mut original_fold = CellFold::new();
        let mut has_superseded_cell = BTreeSet::new();
        for e in &snapshot.entries {
            work.entry()?;
            if !e.posts() || through.is_some_and(|d| e.entry.proposal.effective_date > d) {
                continue;
            }
            let is_original = e.entry.proposal.class == EntryClass::ORIGINAL
                && e.entry.proposal.supersession.is_empty();
            let was_superseded = is_original && !live_vids.contains(&e.vid);
            if is_original {
                for leg in &e.entry.proposal.legs {
                    work.leg()?;
                    let signed = signed_leg(leg.side, leg.amount.mantissa)?;
                    let key = scope.leg_key(&e.period, leg);
                    let cell = original_fold.entry(key.clone()).or_default();
                    cell.0 = cell.0.checked_add(signed).ok_or(LanternError::Overflow(
                        "damages.attested_baseline original fold",
                    ))?;
                    cell.1.insert(e.vid);
                    if was_superseded {
                        has_superseded_cell.insert(key);
                    }
                }
            }
        }
        for key in has_superseded_cell {
            work.compare(1)?;
            if attested_cells.contains(&key) || has_closing_baseline(&key)? {
                continue;
            }
            let Some((original_net, mut cites_set)) = original_fold.remove(&key) else {
                continue;
            };
            let actual_net = actual_fold.get(&key).map_or(0, |(v, _)| *v);
            if let Some((_, act_entries)) = actual_fold.get(&key) {
                cites_set.extend(act_entries.iter().copied());
            }
            if actual_net == original_net {
                continue;
            }
            let delta = reconciliation_arithmetic::discrepancy(actual_net, original_net)
                .ok_or(LanternError::Overflow("damages.attested_baseline delta"))?;
            let cites = register_claim::cites(Self::ID, snapshot, &key, None, cites_set)?;
            let code = snapshot
                .accounts
                .get(&key.account)
                .map_or("?", |a| a.code.as_str());
            let scale = crate::unit_scale(book, key.unit_id)?;
            out.push(finding(
                Self::ID,
                Severity::High,
                Statistic {
                    name: "attested_baseline_delta".into(),
                    value: delta,
                    scale,
                    population,
                },
                cites,
                format!(
                    "account {code} period {} unit {} entity {} effective_through={}: baseline=original_lineage, actual_live_net={actual_net}, original_net={original_net}, baseline_delta={delta}; no applicable RegisterEquals attestation supplies this cell's baseline",
                    key.period, key.unit_id, scope.entity_name(key.entity),
                    through.map_or_else(|| "snapshot".into(), |day| day.0.to_string())
                ),
            ));
        }
        Ok(out)
    }
}

/// Plan §11.6's name for the damages schedule between a counterfactual
/// scenario and trunk. It labels [`compute_scenario_but_for_damages`]'s
/// findings; it is not a registered Lantern procedure, because `fa scenario
/// diff --certify` is that schedule's certified surface.
pub const SCENARIO_BUT_FOR: &str = "damages.but_for";

/// Compute a `damages.but_for` schedule by comparing an actual trunk
/// [`Snapshot`] directly against a counterfactual scenario scratch-book [`Snapshot`]
/// (plan §11.6).
pub fn compute_scenario_but_for_damages(
    actual: &Snapshot,
    but_for_scenario: &Snapshot,
    book: &BookContext,
) -> Result<Vec<Finding>, LanternError> {
    type CellKey = (VId, String, u32);
    let fold_snapshot =
        |snap: &Snapshot| -> Result<BTreeMap<CellKey, (i128, BTreeSet<VId>)>, LanternError> {
            let mut live = snap.live_postings_through(snap.coordinate.effective_through)?;
            live.sort_by_key(|e| e.vid);
            let mut map: BTreeMap<CellKey, (i128, BTreeSet<VId>)> = BTreeMap::new();
            for e in &live {
                for leg in &e.entry.proposal.legs {
                    let signed = signed_leg(leg.side, leg.amount.mantissa)?;
                    let cell = map
                        .entry((leg.account_ref, e.period.clone(), leg.amount.unit.0))
                        .or_default();
                    cell.0 = cell
                        .0
                        .checked_add(signed)
                        .ok_or(LanternError::Overflow("scenario but_for fold"))?;
                    cell.1.insert(e.vid);
                }
            }
            Ok(map)
        };

    let actual_map = fold_snapshot(actual)?;
    let scenario_map = fold_snapshot(but_for_scenario)?;
    let mut keys: BTreeSet<CellKey> = BTreeSet::new();
    for k in actual_map.keys().chain(scenario_map.keys()) {
        keys.insert(k.clone());
    }

    let population = (actual.entries.len() + but_for_scenario.entries.len()).max(1) as u64;
    let mut out = Vec::new();
    for key in keys {
        let (acct_vid, period, unit_id) = &key;
        let actual_net = actual_map.get(&key).map_or(0, |(v, _)| *v);
        let but_for_net = scenario_map.get(&key).map_or(0, |(v, _)| *v);
        if actual_net == but_for_net {
            continue;
        }
        let delta = reconciliation_arithmetic::discrepancy(actual_net, but_for_net)
            .ok_or(LanternError::Overflow("scenario but_for delta"))?;
        let mut cites = vec![Cite::Account(*acct_vid)];
        if actual.periods.contains_key(period) {
            cites.push(Cite::Period(period.clone()));
        }
        if let Some((_, act_entries)) = actual_map.get(&key) {
            for &evid in act_entries {
                if cites.len() < MAX_CITES {
                    cites.push(Cite::Entry(evid));
                }
            }
        }
        let code = actual
            .accounts
            .get(acct_vid)
            .or_else(|| but_for_scenario.accounts.get(acct_vid))
            .map_or("?", |a| a.code.as_str());
        let scale = crate::unit_scale(book, *unit_id)?;
        out.push(finding(
            SCENARIO_BUT_FOR,
            Severity::High,
            Statistic {
                name: "but_for_damages_delta".into(),
                value: delta,
                scale,
                population,
            },
            cites,
            format!(
                "account {code} period {period} unit {unit_id}: actual_net={actual_net}, scenario_but_for_net={but_for_net}, damages_delta={delta}"
            ),
        ));
    }
    Ok(out)
}
