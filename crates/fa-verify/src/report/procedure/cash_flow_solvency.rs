//! Independent inline contractual-maturity replay for cash-flow solvency.
//!
//! Only live original entry terms choose this method. Receipt commitments prove
//! recorded document intake; source document contents and legal truth remain
//! outside statistical recomputation. There are no inferred future inflows.

use std::collections::{BTreeMap, BTreeSet};

use super::super::due_date::{self, Terms, VerifiedUnscheduled};
use super::{
    Entry, MAX_CITES, MAX_FINDINGS, Registry, ReportError, VerifiedProcedureFinding,
    VerifiedProcedureStatistic, failed, text,
};
use crate::blake3::hash_parts;
use crate::codec::{Reader, Writer};
use crate::envelope::{KIND_IMPORT_RECEIPT, LeafEnvelope, Leg, LegDetails, SettlementRef};
use crate::solvency::{EnvelopeOutflow, SameDayOrder, VerifiedLiquidityEnvelopes};

type CellKey = (u32, Option<u128>);
type LegKey = (u128, u16);
type Replay = (Vec<VerifiedProcedureFinding>, u64, u64, u64);
type EvidenceRef = ([u8; 32], [u8; 32], u8);

#[derive(Clone, Default)]
pub(in crate::report) struct Context {
    book: [u8; 16],
    receipts: BTreeMap<[u8; 32], [u8; 32]>,
    duplicate_receipts: BTreeSet<[u8; 32]>,
    terms: BTreeMap<u128, Vec<u8>>,
    evidence: BTreeMap<u128, Vec<EvidenceRef>>,
    settlements: BTreeMap<u128, Vec<Vec<SettlementRef>>>,
}

fn invalid(message: impl Into<String>) -> ReportError {
    failed("procedure_maturity", message)
}

fn arithmetic() -> ReportError {
    failed(
        "procedure_arithmetic",
        "cash-flow maturity amount or work count overflow",
    )
}

fn count(value: usize) -> Result<u64, ReportError> {
    u64::try_from(value).map_err(|_| arithmetic())
}

fn document_oid(book: &[u8; 16], commitment: &[u8; 32]) -> [u8; 32] {
    let mut bytes = Writer::default();
    bytes.bytes(book).bytes(commitment);
    hash_parts(b"fa:oid:document:v1", &[&bytes.buf])
}

/// Read fields from an ImportReceipt whose complete canonical body and digest
/// have already passed the independent envelope decoder.
pub(super) fn receipt(payload: &[u8]) -> Result<([u8; 32], [u8; 32]), ReportError> {
    let mut r = Reader::new(payload);
    r.u16("receipt.version")?;
    r.fixed::<16>("receipt.book")?;
    let oid = r.fixed("receipt.document")?;
    r.u32("receipt.index")?;
    r.fixed::<32>("receipt.previous")?;
    r.u8("receipt.body")?;
    match r.u8("receipt.source")? {
        1 => {
            r.u128("receipt.source_principal")?;
        }
        2 => {
            text(&mut r, 256, "receipt.source_name")?;
            text(&mut r, 256, "receipt.source_version")?;
        }
        3 | 4 => {
            text(&mut r, 256, "receipt.source_identifier")?;
        }
        _ => return Err(invalid("unsupported document intake source")),
    }
    r.u128("receipt.received_by")?;
    Ok((oid, r.fixed("receipt.commitment")?))
}

impl Context {
    pub(in crate::report) fn from_source(
        book: [u8; 16],
        known_at: u64,
        envelopes: &[LeafEnvelope],
        records: &[(usize, &[u8])],
    ) -> Result<Self, ReportError> {
        if envelopes.len() != records.len() {
            return Err(invalid("receipt envelope and payload populations differ"));
        }
        let mut context = Self {
            book,
            ..Self::default()
        };
        for (envelope, &(length, payload)) in envelopes.iter().zip(records) {
            if envelope.kind != KIND_IMPORT_RECEIPT || envelope.commit_seq > known_at {
                continue;
            }
            if envelope.book_id != book {
                return Err(invalid(
                    "maturity evidence intake belongs to a different book",
                ));
            }
            let body = payload
                .get(..length)
                .ok_or_else(|| invalid("truncated intake payload"))?;
            let (oid, commitment) = receipt(body)?;
            if context.receipts.insert(oid, commitment).is_some() {
                context.duplicate_receipts.insert(oid);
            }
        }
        Ok(context)
    }

    pub(in crate::report) fn capture(
        &mut self,
        identity: u128,
        terms: Option<&[u8]>,
        details: &[LegDetails],
        evidence: &[EvidenceRef],
    ) -> Result<(), ReportError> {
        if self
            .settlements
            .insert(
                identity,
                details.iter().map(|leg| leg.settlements.clone()).collect(),
            )
            .is_some()
        {
            return Err(invalid(
                "duplicate original entry identity in maturity source",
            ));
        }
        self.evidence.insert(identity, evidence.to_vec());
        if let Some(terms) = terms {
            self.terms.insert(identity, terms.to_vec());
        }
        Ok(())
    }

    fn documents(&self, entry: u128) -> Result<Vec<[u8; 32]>, ReportError> {
        let refs = self
            .evidence
            .get(&entry)
            .filter(|refs| !refs.is_empty())
            .ok_or_else(|| {
                invalid("every scheduled obligation requires original evidence references")
            })?;
        let mut documents = BTreeSet::new();
        for &(oid, commitment, _) in refs {
            if document_oid(&self.book, &commitment) != oid {
                return Err(invalid(
                    "maturity evidence commitment differs from its book-scoped document locator",
                ));
            }
            if self.duplicate_receipts.contains(&oid)
                || self.receipts.get(&oid) != Some(&commitment)
            {
                return Err(invalid(
                    "original recorded prefix lacks one exact ImportReceipt for maturity evidence",
                ));
            }
            documents.insert(oid);
        }
        Ok(documents.into_iter().collect())
    }
}

#[derive(Clone)]
struct OpenLiability {
    unit: u32,
    entity: Option<u128>,
    digest: [u8; 32],
    original: i128,
    settled: i128,
}

impl OpenLiability {
    fn open(&self) -> Result<i128, ReportError> {
        self.original
            .checked_sub(self.settled)
            .ok_or_else(arithmetic)
    }
}

#[derive(Default)]
struct ScheduleCell {
    outflows: Vec<(EnvelopeOutflow, u128, u16)>,
    maturing: i128,
    deferred: i128,
    disputed: i128,
    documents: BTreeSet<[u8; 32]>,
}

pub(super) fn replay_if_scheduled(
    live: &[&Entry],
    effective_through: Option<i32>,
    horizon_days: u32,
    ordering: SameDayOrder,
    registry: &Registry,
) -> Result<Option<(Replay, VerifiedLiquidityEnvelopes)>, ReportError> {
    let Some(trace) = registry.trace.as_ref() else {
        return Ok(None);
    };
    let Some(context) = trace.cash_flow.as_ref() else {
        return Ok(None);
    };
    if !live
        .iter()
        .any(|entry| context.terms.contains_key(&entry.identity))
    {
        return Ok(None);
    }
    let as_of = effective_through
        .or_else(|| live.iter().filter_map(|entry| entry.effective).max())
        .unwrap_or(0);
    let horizon_end = i32::try_from(horizon_days)
        .ok()
        .filter(|days| *days > 0)
        .and_then(|days| as_of.checked_add(days))
        .ok_or_else(|| {
            failed(
                "procedure_parameters",
                "cash-flow horizon must be positive and fit the civil-day range",
            )
        })?;
    let cash_accounts: BTreeSet<_> = registry
        .account_roles
        .iter()
        .filter(|(_, roles)| roles.contains("cash"))
        .map(|(&account, _)| account)
        .collect();
    if cash_accounts.is_empty()
        || cash_accounts
            .iter()
            .any(|account| registry.account_types.get(account) != Some(&1))
    {
        return Err(failed(
            "procedure_roles",
            "cash-flow solvency requires an authenticated cash role on asset accounts",
        ));
    }

    let mut ordered = live.to_vec();
    ordered.sort_unstable_by_key(|entry| entry.identity);
    let mut named = BTreeSet::new();
    for entry in &ordered {
        let facts = trace
            .entries
            .get(&entry.identity)
            .ok_or_else(|| invalid("missing original legal-entity dimensions"))?;
        if entry.legs.len() != entry.leg_accounts.len()
            || facts.entities.len() != entry.legs.len()
            || facts.entities.iter().any(|entities| entities.len() > 1)
            || entry.effective.is_none_or(|day| day > as_of)
            || context
                .settlements
                .get(&entry.identity)
                .is_none_or(|legs| legs.len() != entry.legs.len())
        {
            return Err(invalid(
                "maturity replay requires complete original live legs at the selected as-of day",
            ));
        }
        named.extend(facts.entities.iter().flatten().copied());
    }
    let entity_for = |entry: u128, ordinal: usize| -> Result<Option<u128>, ReportError> {
        match trace.entries[&entry].entities[ordinal].first() {
            Some(&entity) => Ok(Some(entity)),
            None if named.len() <= 1 => Ok(named.first().copied()),
            None => Err(invalid(
                "multi-entity maturity population contains an unassigned leg",
            )),
        }
    };

    let mut cash = BTreeMap::<CellKey, i128>::new();
    let mut accounts = BTreeMap::<CellKey, BTreeSet<u128>>::new();
    let mut entries = BTreeMap::<CellKey, BTreeSet<u128>>::new();
    let mut liabilities = BTreeMap::<LegKey, OpenLiability>::new();
    let mut seen_settlements = BTreeSet::new();
    let mut settlements = Vec::new();
    let mut scheduled = BTreeMap::<LegKey, Terms>::new();
    let mut population = 0u64;
    let mut leg_work = 0u64;
    for entry in &ordered {
        // Decode only selected live terms: future and reversed declarations
        // cannot switch an earlier report's method or replace its schedule.
        if let Some(bytes) = context.terms.get(&entry.identity) {
            let legs: Vec<_> = entry
                .legs
                .iter()
                .zip(&entry.leg_accounts)
                .map(|(&(unit, mantissa), &(account, debit))| Leg {
                    unit,
                    mantissa,
                    account,
                    debit,
                })
                .collect();
            for (ordinal, term) in due_date::decode_terms(bytes, &legs)? {
                if !legs[usize::from(ordinal)].debit
                    && scheduled.insert((entry.identity, ordinal), term).is_some()
                {
                    return Err(invalid("duplicate contractual liability identity"));
                }
            }
        }
        for (index, (&(unit, amount), &(account, debit))) in
            entry.legs.iter().zip(&entry.leg_accounts).enumerate()
        {
            leg_work = leg_work.checked_add(1).ok_or_else(arithmetic)?;
            let ordinal =
                u16::try_from(index).map_err(|_| invalid("original leg ordinal exceeds u16"))?;
            let entity = entity_for(entry.identity, index)?;
            let key = (unit, entity);
            let kind = registry
                .account_types
                .get(&account)
                .ok_or_else(|| invalid("maturity account declaration is missing"))?;
            let magnitude = amount.checked_abs().ok_or_else(arithmetic)?;
            if cash_accounts.contains(&account) {
                population = population.checked_add(1).ok_or_else(arithmetic)?;
                let signed = if debit {
                    magnitude
                } else {
                    magnitude.checked_neg().ok_or_else(arithmetic)?
                };
                let cell = cash.entry(key).or_default();
                *cell = cell.checked_add(signed).ok_or_else(arithmetic)?;
                accounts.entry(key).or_default().insert(account);
                entries.entry(key).or_default().insert(entry.identity);
            } else if *kind == 2 {
                if !debit {
                    population = population.checked_add(1).ok_or_else(arithmetic)?;
                    if magnitude > 0 {
                        if liabilities
                            .insert(
                                (entry.identity, ordinal),
                                OpenLiability {
                                    unit,
                                    entity,
                                    digest: entry.digest,
                                    original: magnitude,
                                    settled: 0,
                                },
                            )
                            .is_some()
                        {
                            return Err(invalid("duplicate original liability leg"));
                        }
                        accounts.entry(key).or_default().insert(account);
                        entries.entry(key).or_default().insert(entry.identity);
                    }
                } else {
                    for settlement in &context.settlements[&entry.identity][index] {
                        if !seen_settlements.insert((
                            entry.identity,
                            ordinal,
                            settlement.target,
                            settlement.ordinal,
                        )) {
                            return Err(invalid("duplicate settlement edge in maturity source"));
                        }
                        settlements.push(settlement);
                        entries.entry(key).or_default().insert(entry.identity);
                    }
                }
            }
        }
    }

    let mut comparisons = count(settlements.len())?;
    for settlement in settlements {
        let target = liabilities
            .get_mut(&(settlement.target, settlement.ordinal))
            .ok_or_else(|| invalid("settlement targets an absent or out-of-scope liability"))?;
        if target.unit != settlement.unit || target.digest != settlement.digest {
            return Err(invalid(
                "settlement unit or original liability commitment differs",
            ));
        }
        let amount = settlement.amount.checked_abs().ok_or_else(arithmetic)?;
        target.settled = target.settled.checked_add(amount).ok_or_else(arithmetic)?;
        if target.settled > target.original {
            return Err(invalid("settlements exceed the original liability"));
        }
    }
    for (key, liability) in &liabilities {
        if liability.open()? > 0 && !scheduled.contains_key(key) {
            return Err(invalid(
                "incomplete maturity schedule omits an open liability",
            ));
        }
    }
    comparisons = comparisons
        .checked_add(
            count(scheduled.len())?
                .checked_mul(2)
                .ok_or_else(arithmetic)?,
        )
        .ok_or_else(arithmetic)?;
    let mut cells = BTreeMap::<CellKey, ScheduleCell>::new();
    for (&(entry, ordinal), terms) in &scheduled {
        let liability = liabilities
            .get(&(entry, ordinal))
            .ok_or_else(|| invalid("scheduled credit does not identify a booked liability"))?;
        let key = (liability.unit, liability.entity);
        let cell = cells.entry(key).or_default();
        cell.documents.extend(context.documents(entry)?);
        let open = liability.open()?;
        if open == 0 {
            continue;
        }
        match terms.unscheduled {
            Some(VerifiedUnscheduled::MissingMaturity) => {
                return Err(invalid("an open liability has no contractual maturity"));
            }
            Some(VerifiedUnscheduled::Disputed { .. }) => {
                cell.disputed = cell.disputed.checked_add(open).ok_or_else(arithmetic)?;
            }
            Some(VerifiedUnscheduled::NoTerms) => {
                return Err(invalid("an open liability has no declared maturity terms"));
            }
            None => {
                let mut relief = liability.settled;
                for &(due, amount) in &terms.installments {
                    let relieved = relief.min(amount);
                    relief = relief.checked_sub(relieved).ok_or_else(arithmetic)?;
                    let remaining = amount.checked_sub(relieved).ok_or_else(arithmetic)?;
                    if remaining == 0 {
                        continue;
                    }
                    if due <= horizon_end {
                        // Relief changes the amount. The original leg and contractual
                        // date still identify the obligation, including arrears.
                        cell.outflows.push((
                            EnvelopeOutflow {
                                obligation_oid: hash_parts(
                                    b"fa:solvency-obligation-oid:v1",
                                    &[
                                        &entry.to_le_bytes(),
                                        &ordinal.to_le_bytes(),
                                        &due.to_le_bytes(),
                                    ],
                                ),
                                due_date: due,
                                amount_mantissa: remaining,
                            },
                            entry,
                            ordinal,
                        ));
                        cell.maturing = cell
                            .maturing
                            .checked_add(remaining)
                            .ok_or_else(arithmetic)?;
                    } else {
                        cell.deferred = cell
                            .deferred
                            .checked_add(remaining)
                            .ok_or_else(arithmetic)?;
                    }
                }
                if relief != 0 {
                    return Err(invalid(
                        "settlements exceed the complete contractual installments",
                    ));
                }
            }
        }
    }

    let scopes: BTreeSet<_> = cash.keys().chain(cells.keys()).copied().collect();
    comparisons = comparisons
        .checked_add(count(scopes.len())?)
        .ok_or_else(arithmetic)?;
    let mut findings = Vec::new();
    let mut envelopes = VerifiedLiquidityEnvelopes::new();
    for key @ (unit, entity) in scopes {
        let liquid_cash = cash.get(&key).copied().unwrap_or(0).max(0);
        let mut cell = cells.remove(&key).unwrap_or_default();
        cell.outflows
            .sort_by_key(|(o, ..)| (o.due_date.max(as_of), o.obligation_oid));
        let outflows: Vec<_> = cell.outflows.iter().map(|&(o, ..)| o).collect();
        // Inline terms authorize outflows only. No forecast receipts, credit
        // facilities or covenant floors can be inferred from this report.
        let envelope = crate::solvency::replay(
            as_of,
            horizon_end,
            ordering,
            liquid_cash,
            &outflows,
            &[],
            &[],
            &[],
        )
        .map_err(|error| invalid(error.to_string()))?;
        let shortfall = cell
            .maturing
            .checked_sub(liquid_cash)
            .ok_or_else(arithmetic)?
            .max(0);
        if envelope.peak_deficit_mantissa != shortfall {
            return Err(invalid("liquidity path disagrees with scheduled shortfall"));
        }
        let triggering_installment = envelope
            .triggering_obligation_oid
            .map(|oid| {
                cell.outflows
                    .iter()
                    .find_map(|&(o, entry, ordinal)| {
                        (o.obligation_oid == oid).then_some((
                            entry,
                            ordinal,
                            o.due_date,
                            o.amount_mantissa,
                        ))
                    })
                    .ok_or_else(|| {
                        invalid("first breach does not identify a scheduled installment")
                    })
            })
            .transpose()?;
        envelopes.insert(
            key,
            crate::solvency::VerifiedScheduledLiquidity {
                envelope,
                outflows,
                triggering_installment,
            },
        );
        if cell.maturing <= liquid_cash {
            continue;
        }
        let account_cites = accounts.remove(&key).unwrap_or_default();
        let entry_cites = entries.remove(&key).unwrap_or_default();
        if account_cites
            .len()
            .saturating_add(entry_cites.len())
            .saturating_add(cell.documents.len())
            > MAX_CITES
        {
            return Err(failed(
                "bounded_input",
                "the complete scheduled cash-flow basis exceeds the citation bound; no account, entry or document was omitted",
            ));
        }
        if findings.len() == MAX_FINDINGS {
            return Err(failed(
                "bounded_input",
                "scheduled cash-flow findings exceed the certificate bound",
            ));
        }
        let scale = registry.unit_scales.get(&unit).copied().ok_or_else(|| {
            failed(
                "procedure_units",
                "scheduled cash-flow requires the authenticated unit scale",
            )
        })?;
        findings.push(VerifiedProcedureFinding {
            entry: None,
            severity: 3,
            population: population.max(1),
            statistic: VerifiedProcedureStatistic::ScheduledCashFlowShortfall {
                unit, entity, amount: shortfall, scale,
                accounts: account_cites.into_iter().collect(),
                entries: entry_cites.into_iter().collect(),
                documents: cell.documents.into_iter().collect(),
            },
            narrative: format!(
                "unit {unit} cash-flow insolvent over {horizon_days}-day horizon ({}..={}): liquid_cash={liquid_cash}, expected_inflows=0, maturing_obligations={}, maturing_commitments=0, deferred_obligations={}, disputed_obligations={}, shortfall={shortfall} (maturity_basis=authenticated_schedule)",
                crate::bundle::civil(as_of), crate::bundle::civil(horizon_end),
                cell.maturing, cell.deferred, cell.disputed,
            ),
        });
    }
    Ok(Some((
        (findings, count(live.len())?, leg_work, comparisons),
        envelopes,
    )))
}

#[cfg(test)]
mod tests;
