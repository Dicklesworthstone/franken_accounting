//! Balanced changes in each foreign member's complete translated stock.
//!
//! Top-side entries, ownership/intercompany eliminations and the parallel
//! period-income projection stay outside the translation population.

use std::collections::BTreeMap;

use fa_journal::{KernelError, Refusal};
use fa_model::{Id128, Oid, Writer, domain_digest, limits::MAX_LEGS_PER_ENTRY};
use fa_statements::concordat::{EliminationEntry, EliminationLeg};

use super::super::multi_book::write_intercompany_carry;
use super::{
    BookMemberInput, NativeEliminationJournal, NativeMemberTranslation,
    NativeMultiBookConsolidation, encoding, refused,
};
use crate::{BookError, Outcome};

const SOURCE: &[u8] = b"fa:native-reporting-translation-source:v1";
const JOURNAL: &[u8] = b"fa:native-reporting-translation-journal:v1";

/// Bind the public FX detail independently of the native run digest. A
/// caller can edit a displayed statement without altering that digest.
fn source_digest(reports: &[NativeMemberTranslation]) -> Result<Oid, BookError> {
    let mut w = Writer::new();
    w.list(reports, |w, report| {
        w.fixed(&report.book_id.0)
            .str(&report.entity_code)
            .str(&report.retained_earnings_account)
            .str(&report.cta_account)
            .fixed(&report.closing_rate.0)
            .fixed(&report.average_rate.0)
            .list(&report.historical_rates, |w, oid| {
                w.fixed(&oid.0);
            });
        report.result.write_statement(w);
        write_intercompany_carry(w, &report.result.intercompany_carry);
    });
    Ok(Oid(domain_digest(
        SOURCE,
        &[&w.finish().map_err(encoding)?],
    )))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Stock {
    source: Oid,
    // Entity -> group leaf -> closing net (debit positive).
    positions: BTreeMap<Id128, BTreeMap<u128, i128>>,
}

impl Stock {
    /// Consume the same reporting stock that Concordat has just validated.
    /// It includes the closing CTA, the exact Closing placement of income,
    /// and retained earnings at their historical carrying amount.
    pub(super) fn capture(
        reports: &[NativeMemberTranslation],
        prepared: Vec<BookMemberInput>,
    ) -> Result<Self, BookError> {
        let mut foreign: BTreeMap<_, _> = reports
            .iter()
            .map(|r| (r.result.entity_id, r.book_id))
            .collect();
        let mut positions = BTreeMap::new();
        for member in prepared {
            let Some(book) = foreign.remove(&member.entity_id) else {
                continue;
            };
            if member.snapshot.book_id != book {
                return Err(
                    KernelError::Corrupt("translation and member book disagree".into()).into(),
                );
            }
            let mapping: BTreeMap<_, _> = member
                .mapping
                .entries
                .iter()
                .map(|m| (m.source_account_id, m.group_account_id))
                .collect();
            let mut cells = BTreeMap::<u128, i128>::new();
            for row in member.stock {
                if row.debits == row.credits {
                    continue;
                }
                let target = mapping.get(&row.account_id).ok_or_else(|| {
                    KernelError::Corrupt("translated stock lost its group account".into())
                })?;
                let net = cells.entry(*target).or_default();
                *net = row
                    .debits
                    .checked_sub(row.credits)
                    .and_then(|change| net.checked_add(change))
                    .ok_or(fa_registers::RegisterError::Overflow)?;
            }
            cells.retain(|_, net| *net != 0);
            positions.insert(member.entity_id, cells);
        }
        if !foreign.is_empty() || positions.len() != reports.len() {
            return Err(KernelError::Corrupt("incomplete translated member stock".into()).into());
        }
        Ok(Self {
            source: source_digest(reports)?,
            positions,
        })
    }
}

/// Changes to translated trial balances, one balanced entry per changed
/// foreign entity. An entry includes its CTA leg exactly once and conveys
/// no independent authority to post to the underlying member or group book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeReportingJournal {
    previous: Option<Oid>,
    current: Oid,
    entries: Vec<EliminationEntry>,
    bytes: Vec<u8>,
}

impl NativeReportingJournal {
    #[must_use]
    pub fn previous_run_digest(&self) -> Option<Oid> {
        self.previous
    }

    #[must_use]
    pub fn run_digest(&self) -> Oid {
        self.current
    }

    #[must_use]
    pub fn entries(&self) -> &[EliminationEntry] {
        &self.entries
    }

    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn digest(&self) -> Oid {
        Oid(domain_digest(JOURNAL, &[&self.bytes]))
    }
}

fn kinds(run: &NativeMultiBookConsolidation) -> BTreeMap<u128, u8> {
    run.group
        .run
        .balance_sheet
        .mappings
        .iter()
        .map(|m| (m.account.id, m.account.account_type))
        .collect()
}

fn movements(
    previous: Option<&NativeMultiBookConsolidation>,
    current: &NativeMultiBookConsolidation,
) -> Result<Vec<EliminationEntry>, Refusal> {
    let unit_id = current.base_unit.0;
    let positions = &current.reporting_stock.positions;
    let old = previous.map(|prior| &prior.reporting_stock.positions);
    if old.is_some_and(|prior| prior.keys().ne(positions.keys())) {
        return Err(refused(
            "translated membership changed between reporting journals",
        ));
    }
    if positions.is_empty() {
        return Ok(Vec::new());
    }
    let prior_kinds = previous.map(kinds);
    let current_kinds = kinds(current);
    let mut entries = Vec::new();
    for (&entity_id, closing) in positions {
        let mut changes = closing.clone();
        if let Some(opening) = old.and_then(|rows| rows.get(&entity_id)) {
            for (&account, amount) in opening {
                if current_kinds.get(&account) != prior_kinds.as_ref().and_then(|k| k.get(&account))
                {
                    return Err(refused(
                        "a translated opening leaf disappeared or changed account type",
                    ));
                }
                let change = changes.entry(account).or_default();
                *change = change
                    .checked_sub(*amount)
                    .ok_or_else(|| refused("reporting movement exceeds the amount range"))?;
            }
        }
        let mut legs = Vec::new();
        for (account_id, change) in changes {
            if change == 0 {
                continue;
            }
            if !current_kinds.contains_key(&account_id) || legs.len() >= MAX_LEGS_PER_ENTRY {
                return Err(refused(
                    "translated movement exceeds the leg limit or names a missing group leaf",
                ));
            }
            let amount = change
                .checked_abs()
                .ok_or_else(|| refused("reporting movement magnitude exceeds the amount range"))?;
            legs.push(EliminationLeg {
                entity_id,
                account_id,
                unit_id,
                debits: if change > 0 { amount } else { 0 },
                credits: if change < 0 { amount } else { 0 },
            });
        }
        if legs.is_empty() {
            continue;
        }
        let entry = EliminationEntry {
            code: format!("TRANSLATE-{}", entity_id.to_hex()),
            description: format!(
                "Change in translated member stock for {}",
                current.group.period
            ),
            unit_id,
            legs,
        };
        if !entry.is_balanced() {
            return Err(refused(
                "translated movement does not balance independently for its entity",
            ));
        }
        entries.push(entry);
    }
    Ok(entries)
}

impl NativeMultiBookConsolidation {
    /// Start from zero, carry a contiguous prior period, or correct an earlier
    /// version of the same period. In a revision the new and old translations
    /// share an opening so only their *ending* CTA difference is recognized.
    pub fn reporting_journal(&self, previous: Option<&Self>) -> Outcome<NativeReportingJournal> {
        Ok(self
            .movement_journals(previous)?
            .map(|(_, reporting)| reporting))
    }

    /// Derive both disjoint layers from one authenticated pair of reports,
    /// sharing identity, period, pin, mapping and exact FX predecessor checks.
    pub fn movement_journals(
        &self,
        previous: Option<&Self>,
    ) -> Outcome<(NativeEliminationJournal, NativeReportingJournal)> {
        let elimination = match self.elimination_journal(previous)? {
            Ok(journal) => journal,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut w = Writer::new();
        w.fixed(JOURNAL).bool(previous.is_some());
        for run in previous.into_iter().chain(std::iter::once(self)) {
            if run.reporting_stock.source != source_digest(&run.translations)? {
                return Ok(Err(refused(
                    "the translated reporting source differs from its native computation",
                )));
            }
            w.fixed(&run.run_digest.0)
                .fixed(&run.input_digest.0)
                .fixed(&run.reporting_stock.source.0);
        }
        let entries = match movements(previous, self) {
            Ok(entries) => entries,
            Err(refusal) => return Ok(Err(refusal)),
        };
        EliminationEntry::write_list(&mut w, &entries);
        let reporting = NativeReportingJournal {
            previous: previous.map(|run| run.run_digest),
            current: self.run_digest,
            entries,
            bytes: w.finish().map_err(encoding)?,
        };
        Ok(Ok((elimination, reporting)))
    }
}
