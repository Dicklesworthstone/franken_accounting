//! Independent account-valuation schedules for balance-sheet solvency.
//!
//! Source entries supply the complete dated inputs. Signed journal intake
//! proves evidence commitments, not an appraisal's contents or economic truth.
//! Instrument targets bind to their book-scoped REA declaration and its
//! original carrying account and native unit at the certificate frontier.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    Entry, MAX_CITES, MAX_FINDINGS, Registry, ReportError, VerifiedProcedureFinding,
    VerifiedProcedureStatistic, failed, text,
};
use crate::blake3::hash_parts;
use crate::codec::{Reader, Writer};
use crate::envelope::{KIND_IMPORT_RECEIPT, LeafEnvelope};
use crate::report::metadata::Schema;

type EvidenceRef = ([u8; 32], [u8; 32], u8);
type Target = (u128, u32, Option<u128>);
type Scope = (u32, Option<u128>);
type Replay = (Vec<VerifiedProcedureFinding>, u64, u64, u64);

#[derive(Clone, Debug)]
struct Term {
    id: String,
    instrument: Option<u128>,
    target: Target,
    basis: u8,
    date_law: u8,
    from: i32,
    through: i32,
    amount: i128,
    supersedes: Option<String>,
}

impl Term {
    fn description(&self) -> String {
        let basis = if self.basis == 1 {
            "signed_delta"
        } else {
            "absolute_signed_basis"
        };
        let dates = if self.date_law == 1 {
            format!("exact_as_of({})", crate::bundle::civil(self.from))
        } else {
            format!(
                "window({}..={})",
                crate::bundle::civil(self.from),
                crate::bundle::civil(self.through)
            )
        };
        format!("{}:{basis}:{dates}", self.id)
    }
}

#[derive(Clone, Default)]
pub(in crate::report) struct Context {
    book: [u8; 16],
    receipts: BTreeMap<[u8; 32], [u8; 32]>,
    duplicate_receipts: BTreeSet<[u8; 32]>,
    accounts: BTreeMap<u128, (bool, i64)>,
    terms: BTreeMap<u128, Vec<Term>>,
    evidence: BTreeMap<u128, Vec<EvidenceRef>>,
    authors: BTreeMap<u128, u128>,
}

fn invalid(why: impl Into<String>) -> ReportError {
    failed("procedure_valuation", why)
}

fn arithmetic() -> ReportError {
    failed(
        "procedure_arithmetic",
        "valuation amount or work count overflow",
    )
}

fn count(n: usize) -> Result<u64, ReportError> {
    u64::try_from(n).map_err(|_| arithmetic())
}

fn decode(bytes: &[u8]) -> Result<Vec<Term>, ReportError> {
    let mut r = Reader::new(bytes);
    if r.u16("valuation.version")? != 1 {
        return Err(invalid("unsupported inline valuation version"));
    }
    let n = r.count(256, 1, "valuation.terms")?;
    if n == 0 {
        return Err(invalid("a valuation extension cannot be empty"));
    }
    let mut terms: Vec<Term> = Vec::with_capacity(n);
    for _ in 0..n {
        let id = text(&mut r, 128, "valuation.id")?.to_string();
        if id.is_empty() || terms.last().is_some_and(|last| last.id >= id) {
            return Err(invalid(
                "valuation ids must be nonempty and strictly ordered",
            ));
        }
        let instrument = match r.u8("valuation.subject")? {
            1 => None,
            2 => Some(r.u128("valuation.instrument")?),
            _ => return Err(invalid("unknown valuation subject")),
        };
        let account = r.u128("valuation.account")?;
        let entity = if r.present("valuation.entity")? {
            Some(r.u128("valuation.entity_id")?)
        } else {
            None
        };
        let unit = r.u32("valuation.unit")?;
        let basis = r.u8("valuation.basis")?;
        if !matches!(basis, 1 | 2) {
            return Err(invalid("unknown valuation basis law"));
        }
        let date_law = r.u8("valuation.applicability")?;
        if !matches!(date_law, 1 | 2) {
            return Err(invalid("unknown valuation applicability law"));
        }
        let from = r.i32("valuation.from")?;
        let through = if date_law == 2 {
            r.i32("valuation.through")?
        } else {
            from
        };
        if through < from {
            return Err(invalid("valuation applicability window is reversed"));
        }
        let amount = r.i128("valuation.amount")?;
        let supersedes = if r.present("valuation.supersedes")? {
            let prior = text(&mut r, 128, "valuation.prior")?.to_string();
            if prior.is_empty() || prior == id {
                return Err(invalid("valuation cannot supersede itself or an empty id"));
            }
            Some(prior)
        } else {
            None
        };
        terms.push(Term {
            id,
            instrument,
            target: (account, unit, entity),
            basis,
            date_law,
            from,
            through,
            amount,
            supersedes,
        });
    }
    r.finish("inline valuation")?;
    Ok(terms)
}

impl Context {
    pub(in crate::report) fn from_source(
        book: [u8; 16],
        known_at: u64,
        schema: &Schema,
        envelopes: &[LeafEnvelope],
        records: &[(usize, &[u8])],
    ) -> Result<Self, ReportError> {
        if envelopes.len() != records.len() {
            return Err(invalid("receipt envelope and payload populations differ"));
        }
        let mut context = Self {
            book,
            accounts: schema
                .accounts
                .iter()
                .map(|(&id, a)| (id, (a.is_leaf, a.unit_policy)))
                .collect(),
            ..Self::default()
        };
        for (envelope, &(length, payload)) in envelopes.iter().zip(records) {
            if envelope.kind != KIND_IMPORT_RECEIPT || envelope.commit_seq > known_at {
                continue;
            }
            if envelope.book_id != book {
                return Err(invalid("valuation intake belongs to another book"));
            }
            let payload = payload
                .get(..length)
                .ok_or_else(|| invalid("truncated intake payload"))?;
            let (oid, commitment) = super::cash_flow_solvency::receipt(payload)?;
            if context.receipts.insert(oid, commitment).is_some() {
                context.duplicate_receipts.insert(oid);
            }
        }
        Ok(context)
    }

    pub(in crate::report) fn capture(
        &mut self,
        entry: u128,
        principal: u128,
        terms: Option<&[u8]>,
        evidence: &[EvidenceRef],
    ) -> Result<(), ReportError> {
        let Some(bytes) = terms else {
            return Ok(());
        };
        if self.terms.insert(entry, decode(bytes)?).is_some() {
            return Err(invalid("duplicate source identity for valuation terms"));
        }
        self.authors.insert(entry, principal);
        self.evidence.insert(entry, evidence.to_vec());
        Ok(())
    }

    /// Bind every instrument in the original prefix, including a declaration
    /// attached to a future posting. REA identities are snapshot metadata, so
    /// a CreateInstrument may follow the valuation but must be known at the
    /// certificate frontier. An effective-date cutoff only selects postings.
    pub(in crate::report) fn bind_instruments<'a>(
        &self,
        controls: impl Iterator<Item = ([u8; 16], [u8; 16], &'a [u8])>,
    ) -> Result<(), ReportError> {
        let mut required = BTreeMap::new();
        for term in self.terms.values().flatten() {
            if let Some(instrument) = term.instrument {
                let expected = (term.target.0, term.target.1);
                if required
                    .insert(instrument, expected)
                    .is_some_and(|prior| prior != expected)
                {
                    return Err(invalid(
                        "one instrument names conflicting carrying accounts or units",
                    ));
                }
            }
        }
        if required.is_empty() {
            return Ok(());
        }
        let mut found = BTreeSet::new();
        for (book, branch, body) in controls {
            if book != self.book || branch != [0; 16] {
                return Err(invalid(
                    "instrument declaration is outside the original trunk schema",
                ));
            }
            let mut r = Reader::new(body);
            let code = text(&mut r, 64, "instrument.code")?;
            let name = text(&mut r, 256, "instrument.name")?;
            if code.is_empty() || name.is_empty() || !(1..=9).contains(&r.u8("instrument.kind")?) {
                return Err(invalid("invalid instrument code, name or kind"));
            }
            let unit = r.u32("instrument.unit")?;
            r.u128("instrument.held_at_party")?;
            let account = r.u128("instrument.mirrors_account")?;
            crate::report::native_subledger::external_ids(&mut r)?;
            r.finish("instrument declaration")?;
            let instrument = crate::report::metadata::framed_identity(
                b"fa:vid:instrument:v1",
                &[&self.book, code.as_bytes()],
            );
            if let Some(expected) = required.get(&instrument)
                && (*expected != (account, unit) || !found.insert(instrument))
            {
                return Err(invalid(
                    "instrument declaration is duplicated or differs from its valuation's carrying account or unit",
                ));
            }
        }
        if found.len() != required.len() {
            return Err(invalid(
                "instrument valuation lacks its original book-scoped CreateInstrument declaration",
            ));
        }
        Ok(())
    }

    fn documents(&self, entry: u128) -> Result<BTreeSet<[u8; 32]>, ReportError> {
        let refs = self
            .evidence
            .get(&entry)
            .filter(|refs| !refs.is_empty())
            .ok_or_else(|| invalid("every valuation requires original evidence references"))?;
        let mut documents = BTreeSet::new();
        for &(oid, commitment, _) in refs {
            let mut bytes = Writer::default();
            bytes.bytes(&self.book).bytes(&commitment);
            if hash_parts(b"fa:oid:document:v1", &[&bytes.buf]) != oid
                || self.duplicate_receipts.contains(&oid)
                || self.receipts.get(&oid) != Some(&commitment)
            {
                return Err(invalid(
                    "valuation evidence lacks one exact original document intake commitment",
                ));
            }
            documents.insert(oid);
        }
        Ok(documents)
    }
}

pub(super) fn replay_if_declared(
    live: &[&Entry],
    effective_through: Option<i32>,
    haircut_bps: u32,
    registry: &Registry,
) -> Result<Option<Replay>, ReportError> {
    super::balance_screens::retained_assets(0, haircut_bps)?;
    let Some(trace) = registry.trace.as_ref() else {
        return Ok(None);
    };
    let Some(context) = trace.valuations.as_ref() else {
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
    let mut ordered = live.to_vec();
    ordered.sort_unstable_by_key(|entry| entry.identity);
    // The map is keyed by declared identity, never by the producer's findings.
    let mut declarations = BTreeMap::<&str, (&Term, u64, u128)>::new();
    let mut publication_documents = BTreeMap::new();
    for entry in &ordered {
        if entry.effective.is_none_or(|day| day > as_of) {
            return Err(invalid(
                "valuation population is not a live as-of selection",
            ));
        }
        if let Some(terms) = context.terms.get(&entry.identity) {
            if context
                .authors
                .get(&entry.identity)
                .is_none_or(|author| *author == 0)
            {
                return Err(invalid("valuation source has no declared principal"));
            }
            publication_documents.insert(entry.identity, context.documents(entry.identity)?);
            for term in terms {
                let (account, unit, _) = term.target;
                if term.id.trim().is_empty()
                    || !registry.unit_scales.contains_key(&unit)
                    || !matches!(registry.account_types.get(&account), Some(1 | 2))
                    || context
                        .accounts
                        .get(&account)
                        .is_none_or(|&(leaf, policy)| {
                            !leaf || policy >= 0 && policy != i64::from(unit)
                        })
                {
                    return Err(invalid(
                        "valuation target must be a registered leaf asset or liability in its declared unit",
                    ));
                }
                if declarations
                    .insert(&term.id, (term, entry.recorded_at, entry.identity))
                    .is_some()
                {
                    return Err(invalid(
                        "duplicate valuation id in the selected live history",
                    ));
                }
            }
        }
    }
    let mut successors = BTreeMap::<&str, &str>::new();
    for (&id, &(term, recorded, _)) in &declarations {
        if let Some(prior_id) = term.supersedes.as_deref() {
            let &(prior, prior_recorded, _) = declarations
                .get(prior_id)
                .ok_or_else(|| invalid("valuation supersedes an absent selected input"))?;
            if prior.target != term.target || prior_recorded > recorded {
                return Err(invalid(
                    "valuation supersession changes subject scope or points to a later publication",
                ));
            }
            if successors.insert(prior_id, id).is_some() {
                return Err(invalid(
                    "conflicting valuations supersede the same predecessor",
                ));
            }
        }
    }
    // One predecessor and successor per node means disjoint chains or cycles.
    // Mark each node once rather than rewalking every suffix of a long chain.
    let mut visited = BTreeSet::new();
    for &id in declarations.keys() {
        let mut path = BTreeSet::new();
        let mut cursor = id;
        while !visited.contains(cursor) {
            if !path.insert(cursor) {
                return Err(invalid("valuation supersession contains a cycle"));
            }
            let Some(next) = successors.get(cursor) else {
                break;
            };
            cursor = next;
        }
        visited.extend(path);
    }
    let mut active = BTreeMap::<Target, &Term>::new();
    for (&id, &(term, _, _)) in &declarations {
        if successors.contains_key(id) {
            continue;
        }
        if as_of < term.from || as_of > term.through {
            return Err(invalid(
                "an active valuation is stale or future-effective under its declared date law",
            ));
        }
        if active.insert(term.target, term).is_some() {
            return Err(invalid(
                "multiple active valuations target the same account, unit and entity",
            ));
        }
    }
    let mut named_entities = BTreeSet::new();
    for entry in &ordered {
        let facts = trace
            .entries
            .get(&entry.identity)
            .ok_or_else(|| invalid("valuation source lacks original legal-entity dimensions"))?;
        if entry.legs.len() != entry.leg_accounts.len()
            || facts.entities.len() != entry.legs.len()
            || facts.entities.iter().any(|entities| entities.len() > 1)
        {
            return Err(invalid(
                "valuation source leg shape or entity cardinality differs",
            ));
        }
        named_entities.extend(facts.entities.iter().flatten().copied());
    }
    let mut nets = BTreeMap::<Target, i128>::new();
    let mut citations = BTreeMap::<Scope, (BTreeSet<u128>, u64)>::new();
    let mut leg_work = 0u64;
    for entry in &ordered {
        let facts = &trace.entries[&entry.identity];
        for ((&(unit, amount), &(account, debit)), entities) in entry
            .legs
            .iter()
            .zip(&entry.leg_accounts)
            .zip(&facts.entities)
        {
            leg_work = leg_work.checked_add(1).ok_or_else(arithmetic)?;
            let entity = if let Some(&entity) = entities.first() {
                Some(entity)
            } else if named_entities.len() <= 1 {
                named_entities.first().copied()
            } else {
                return Err(invalid(
                    "multi-entity valuation population contains an unassigned leg",
                ));
            };
            let kind = registry
                .account_types
                .get(&account)
                .ok_or_else(|| invalid("valuation fold account declaration is absent"))?;
            if !matches!(*kind, 1 | 2) {
                if context.terms.contains_key(&entry.identity) {
                    citations
                        .entry((unit, entity))
                        .or_default()
                        .0
                        .insert(entry.identity);
                }
                continue;
            }
            let magnitude = amount.checked_abs().ok_or_else(arithmetic)?;
            let signed = if debit {
                magnitude
            } else {
                magnitude.checked_neg().ok_or_else(arithmetic)?
            };
            let net = nets.entry((account, unit, entity)).or_default();
            *net = net.checked_add(signed).ok_or_else(arithmetic)?;
            let (entries, population) = citations.entry((unit, entity)).or_default();
            entries.insert(entry.identity);
            *population = population.checked_add(1).ok_or_else(arithmetic)?;
        }
    }
    for &target in active.keys() {
        nets.entry(target).or_default();
    }
    let comparisons = count(declarations.len())?
        .checked_add(count(nets.len())?)
        .ok_or_else(arithmetic)?;
    #[derive(Default)]
    struct Row {
        book_assets: i128,
        assets: i128,
        book_liabilities: i128,
        liabilities: i128,
        accounts: BTreeSet<u128>,
        applied: BTreeMap<String, String>,
        documents: BTreeSet<[u8; 32]>,
        instruments: BTreeSet<u128>,
        evidence_entries: BTreeSet<u128>,
    }
    let mut rows = BTreeMap::<Scope, Row>::new();
    for (target @ (account, unit, entity), net) in nets {
        let kind = registry.account_types[&account];
        let book_basis = if kind == 1 {
            net
        } else {
            net.checked_neg().ok_or_else(arithmetic)?
        };
        let row = rows.entry((unit, entity)).or_default();
        row.accounts.insert(account);
        let valued = if let Some(term) = active.remove(&target) {
            let value = if term.basis == 1 {
                book_basis.checked_add(term.amount).ok_or_else(arithmetic)?
            } else {
                term.amount
            };
            // The native closure retains this exact delta even for a replacement.
            value.checked_sub(book_basis).ok_or_else(arithmetic)?;
            row.applied.insert(term.id.clone(), term.description());
            // A source may declare many targets. Keep its document set once
            // and merge it once per output scope, including every predecessor.
            // Deduplication is row-local: another unit/entity still receives
            // that publication's complete evidence closure.
            let mut predecessor = Some(term.id.as_str());
            while let Some(id) = predecessor {
                let (input, _, source) = declarations[id];
                row.instruments.extend(input.instrument);
                if row.evidence_entries.insert(source) {
                    row.documents
                        .extend(publication_documents[&source].iter().copied());
                }
                predecessor = input.supersedes.as_deref();
            }
            value
        } else {
            book_basis
        };
        let (book_sum, sum) = if kind == 1 {
            (&mut row.book_assets, &mut row.assets)
        } else {
            (&mut row.book_liabilities, &mut row.liabilities)
        };
        *book_sum = book_sum.checked_add(book_basis).ok_or_else(arithmetic)?;
        *sum = sum.checked_add(valued).ok_or_else(arithmetic)?;
    }
    let mut findings = Vec::new();
    for ((unit, entity), row) in rows {
        let adjusted = super::balance_screens::retained_assets(row.assets, haircut_bps)?;
        if row.liabilities <= adjusted {
            adjusted
                .checked_sub(row.liabilities)
                .ok_or_else(arithmetic)?;
            continue;
        }
        let deficit = row
            .liabilities
            .checked_sub(adjusted)
            .ok_or_else(arithmetic)?;
        let (entries, population) = citations.remove(&(unit, entity)).unwrap_or_default();
        if row
            .accounts
            .len()
            .saturating_add(entries.len())
            .saturating_add(row.documents.len())
            > MAX_CITES
            || findings.len() == MAX_FINDINGS
        {
            return Err(failed(
                "bounded_input",
                "complete valuation findings or citations exceed the report bound; no source was omitted",
            ));
        }
        let population = population
            .checked_add(count(row.applied.len())?)
            .ok_or_else(arithmetic)?
            .max(1);
        let summary = if row.applied.is_empty() {
            "none".to_string()
        } else {
            row.applied.into_values().collect::<Vec<_>>().join(",")
        };
        let scale = registry
            .unit_scales
            .get(&unit)
            .copied()
            .ok_or_else(|| invalid("valuation amount uses an undeclared native unit"))?;
        findings.push(VerifiedProcedureFinding {
            entry: None,
            severity: 4,
            statistic: VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
                unit, entity, amount: deficit, scale,
                accounts: row.accounts.into_iter().collect(),
                entries: entries.into_iter().collect(),
                documents: row.documents.into_iter().collect(),
                instruments: row.instruments.into_iter().collect(),
            },
            population,
            narrative: format!("unit {unit} signed balance-sheet deficit: book_asset_basis={}, asset_basis={}, adjusted_assets={adjusted}, book_liabilities={}, total_liabilities={}, insolvency_deficit={deficit} (haircut_bps={haircut_bps}; valuations=[{summary}]; technical solvency predicate)", row.book_assets, row.assets, row.book_liabilities, row.liabilities),
        });
    }
    Ok(Some((findings, count(live.len())?, leg_work, comparisons)))
}

#[cfg(test)]
mod tests;
