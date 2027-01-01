//! Registers by legal entity (plan §5.3 over §4.1's `Book.entities`;
//! FA-INV-01 `per-entity`; §9.4 `RegisterEquals`).
//!
//! A cell `(account, unit, period, legal_entity)` is the same deterministic
//! fold over committed payloads as the plain register, keyed one dimension
//! finer: each leg's entity is the legal-entity value of its
//! `dimension_set` (the book's single entity when it names none, `None` in a
//! book that declares none). Cash by legal entity is this fold restricted
//! to the cash accounts. [`verify_entities`] refolds it and proves it
//! against the journal: per (account, unit) the entity cells sum to the
//! plain fold's cell, every committed entry of the period balances per
//! `(unit, entity)`, and in a multi-entity book every leg names a declared
//! entity. A [`RegisterEquals`] claim binds a cell's key and value to the
//! fold digest at the sequence it was evaluated at, so the claim itself can
//! never become false; [`check_register_equals`] refolds at that sequence.

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::attestation::ClosingBalanceClaim;
use fa_journal::chart::AccountEffectivity;
use fa_journal::entity::leg_entity;
use fa_journal::genesis::{BookContext, BookSpec, UnitPolicy, read_book_spec_at};
use fa_journal::refusal::{Refusal, code, exit};
use fa_journal::rows::AccountRow;
use fa_journal::{KernelError, admits_unit};
use fa_model::symbols::label;
use fa_model::{AccountType, Entry, EntryClass, LegPayload, Writer};
use fa_money::{Amount, Side, UnitId};
use fa_time::DateDay;
use fgdb::Database;
use fgdb_crypto::Hasher;
use fgdb_types::{CommitSeq, QueryCx, VId};

use crate::{
    EntryReadCount, Fold, PeriodFolds, PeriodOf, RegisterCapacity, RegisterError, capacity_add,
    contribution_seq, entries_at, entries_at_counted_with_context, entry_period, fold_period_at,
    folds_at, migration_activations, period_at, report_checkpoint, resolutions, resolve_known_at,
};

pub const ENTITY_FOLD_DIGEST_DOMAIN: &[u8] = b"fa:register-entity-fold:v1";
/// Domain of the digest a `ClosingBalance` claim binds.
pub const ENTITY_STOCK_DIGEST_DOMAIN: &[u8] = b"fa:register-entity-stock:v1";

/// A register cell one dimension finer than [`crate::CellKey`]: the legal
/// entity the legs belong to (`None` in a book that declares none).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntityCellKey {
    pub account: VId,
    pub unit_id: u32,
    pub period: String,
    pub entity: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityCell {
    pub key: EntityCellKey,
    pub debits: i128,
    pub credits: i128,
    pub entry_count: u64,
}

/// The per-entity fold of one period at `known_at`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityFold {
    pub period: String,
    pub known_at: CommitSeq,
    pub cells: Vec<EntityCell>,
    pub pending: Vec<EntityCell>,
    pub watermark: Option<CommitSeq>,
    pub fold_digest: [u8; 32],
}

impl EntityFold {
    /// The posted cell at `key`, if any leg touched it.
    #[must_use]
    pub fn cell(&self, key: &EntityCellKey) -> Option<&EntityCell> {
        self.cells.iter().find(|c| c.key == *key)
    }
}

/// The entity a committed leg belongs to: its declared value's code, the
/// single entity when it names none, `None` when the book declares none.
fn entity_of(spec: &BookSpec, leg: &LegPayload) -> Option<String> {
    leg_entity(spec, leg).or_else(|| match spec.entities.as_slice() {
        [only] => Some(only.code.clone()),
        _ => None,
    })
}

fn add_entry(
    cells: &mut BTreeMap<EntityCellKey, EntityCell>,
    spec: &BookSpec,
    entry: &Entry,
    period: &str,
    (vid, recorded_at): (VId, CommitSeq),
    known_at: CommitSeq,
) -> Result<(), RegisterError> {
    let mut touched = BTreeSet::new();
    for leg in &entry.proposal.legs {
        let key = EntityCellKey {
            account: leg.account_ref,
            unit_id: leg.amount.unit.0,
            period: period.into(),
            entity: entity_of(spec, leg),
        };
        let cell = cells.entry(key.clone()).or_insert_with(|| EntityCell {
            key: key.clone(),
            debits: 0,
            credits: 0,
            entry_count: 0,
        });
        let slot = match leg.side {
            Side::Debit => &mut cell.debits,
            Side::Credit => &mut cell.credits,
        };
        capacity_add(slot, leg.amount.mantissa, |accumulated| RegisterCapacity {
            account: key.account,
            unit_id: key.unit_id,
            functional: false,
            pending: entry.proposal.class == EntryClass::PENDING,
            side: leg.side,
            periods: vec![period.into()],
            effective_through: None,
            by_entity: true,
            entity: key.entity.clone(),
            source: entry.entry_ref(vid),
            recorded_at,
            known_at,
            accumulated,
            incoming: leg.amount.mantissa,
        })?;
        touched.insert(key);
    }
    for key in touched {
        let cell = cells
            .get_mut(&key)
            .ok_or_else(|| KernelError::Corrupt("missing entity fold cell".into()))?;
        cell.entry_count = cell
            .entry_count
            .checked_add(1)
            .ok_or(RegisterError::Overflow)?;
    }
    Ok(())
}

fn fold_entity_leg_contribution(
    prev: [u8; 32],
    (commit_seq, entry, ordinal): (CommitSeq, VId, u16),
    leg: &LegPayload,
    entity: Option<&String>,
) -> Result<[u8; 32], RegisterError> {
    let mut w = Writer::new();
    w.fixed(&prev)
        .u64(commit_seq.0)
        .u128(entry.0)
        .u16(ordinal)
        .u128(leg.account_ref.0)
        .u32(leg.amount.unit.0)
        .opt(entity, |w, e| {
            w.str(e);
        })
        .u8(match leg.side {
            Side::Debit => 0,
            Side::Credit => 1,
        })
        .i128(leg.amount.mantissa);
    let mut h = Hasher::new();
    h.update(b"fa:register-entity-leg-contribution:v1");
    h.update(&w.finish().map_err(RegisterError::Encoding)?);
    Ok(h.finalize().0)
}

fn fold_entity_entry_contributions(
    mut acc: [u8; 32],
    spec: &BookSpec,
    commit_seq: CommitSeq,
    entry_vid: VId,
    entry: &Entry,
) -> Result<[u8; 32], RegisterError> {
    for (ordinal, leg) in entry.proposal.legs.iter().enumerate() {
        let ordinal = u16::try_from(ordinal)
            .map_err(|_| KernelError::Corrupt("leg ordinal exceeds u16".into()))?;
        let entity = entity_of(spec, leg);
        acc = fold_entity_leg_contribution(
            acc,
            (commit_seq, entry_vid, ordinal),
            leg,
            entity.as_ref(),
        )?;
    }
    Ok(acc)
}

fn digest_of(
    period: &str,
    cells: &[EntityCell],
    pending: &[EntityCell],
    watermark: Option<CommitSeq>,
    posted_legs_digest: [u8; 32],
    pending_holds: &BTreeMap<(CommitSeq, VId), [u8; 32]>,
) -> Result<[u8; 32], RegisterError> {
    let mut w = Writer::new();
    w.str(period)
        .opt(watermark.as_ref(), |w, s| {
            w.u64(s.0);
        })
        .fixed(&posted_legs_digest);
    let holds: Vec<_> = pending_holds.iter().collect();
    w.list(&holds, |w, ((seq, vid), digest)| {
        w.u64(seq.0).u128(vid.0).fixed(*digest);
    });
    for column in [cells, pending] {
        w.list(column, |w, c| {
            w.u128(c.key.account.0)
                .u32(c.key.unit_id)
                .str(&c.key.period)
                .opt(c.key.entity.as_ref(), |w, e| {
                    w.str(e);
                })
                .i128(c.debits)
                .i128(c.credits)
                .u64(c.entry_count);
        });
    }
    let mut h = Hasher::new();
    h.update(ENTITY_FOLD_DIGEST_DOMAIN);
    h.update(&w.finish().map_err(RegisterError::Encoding)?);
    Ok(h.finalize().0)
}

pub(crate) fn book_spec<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    at: CommitSeq,
) -> Result<BookSpec, RegisterError> {
    Ok(read_book_spec_at(db, at)?
        .ok_or_else(|| KernelError::Corrupt("no book spec on the root".into()))?)
}

/// The journal as known at one sequence, read and decoded once for every
/// period folded from it.
struct EntityJournal {
    known_at: CommitSeq,
    spec: BookSpec,
    entries: Vec<(VId, Entry, CommitSeq)>,
    resolved: BTreeMap<VId, CommitSeq>,
    activated: BTreeMap<VId, CommitSeq>,
    /// The places in `entries` of those with legs, by the period they belong
    /// to, in journal order.
    by_period: BTreeMap<String, Vec<usize>>,
}

impl EntityJournal {
    fn read<V: asupersync::fs::Vfs + Clone>(
        db: &Database<V>,
        cx: Option<&QueryCx>,
        book: &BookContext,
        known_at: CommitSeq,
    ) -> Result<Self, RegisterError> {
        let spec = book_spec(db, known_at)?;
        let entries = entries_at_counted_with_context(
            db,
            cx,
            book,
            known_at,
            &mut EntryReadCount::default(),
        )?;
        Self::of(book, spec, entries, known_at)
    }

    /// `entries`, all those of the snapshot at `known_at`, by period.
    fn of(
        book: &BookContext,
        spec: BookSpec,
        entries: Vec<(VId, Entry, CommitSeq)>,
        known_at: CommitSeq,
    ) -> Result<Self, RegisterError> {
        let resolved = resolutions(&entries)?;
        let activated = migration_activations(&entries)?;
        let mut period_of = PeriodOf::new(book);
        let mut by_period: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (place, (_, entry, _)) in entries.iter().enumerate() {
            if entry.proposal.legs.is_empty() {
                continue;
            }
            let period = period_of.period(entry)?;
            if let Some(places) = by_period.get_mut(period) {
                places.push(place);
            } else {
                by_period.insert(period.to_string(), vec![place]);
            }
        }
        Ok(Self {
            known_at,
            spec,
            entries,
            resolved,
            activated,
            by_period,
        })
    }

    /// The entries with legs that belong to `period_code`, in journal order.
    fn entries_of(&self, period_code: &str) -> impl Iterator<Item = &(VId, Entry, CommitSeq)> {
        self.by_period
            .get(period_code)
            .into_iter()
            .flatten()
            .filter_map(move |place| self.entries.get(*place))
    }

    fn fold(&self, period_code: &str) -> Result<EntityFold, RegisterError> {
        let mut cells: BTreeMap<EntityCellKey, EntityCell> = BTreeMap::new();
        let mut pending: BTreeMap<EntityCellKey, EntityCell> = BTreeMap::new();
        let mut watermark: Option<CommitSeq> = None;
        let mut posted_legs_digest = [0u8; 32];
        let mut pending_holds = BTreeMap::new();
        for (vid, entry, created_at) in self.entries_of(period_code) {
            let contribution = contribution_seq(entry, *created_at, &self.activated)?;
            watermark = Some(watermark.map_or(contribution, |w| w.max(contribution)));
            if entry.proposal.class == EntryClass::PENDING {
                if let Some(release) = self.resolved.get(vid) {
                    watermark = Some(watermark.map_or(*release, |w| w.max(*release)));
                } else {
                    add_entry(
                        &mut pending,
                        &self.spec,
                        entry,
                        period_code,
                        (*vid, *created_at),
                        self.known_at,
                    )?;
                    let hold_digest = fold_entity_entry_contributions(
                        [0u8; 32],
                        &self.spec,
                        *created_at,
                        *vid,
                        entry,
                    )?;
                    pending_holds.insert((*created_at, *vid), hold_digest);
                }
            } else {
                add_entry(
                    &mut cells,
                    &self.spec,
                    entry,
                    period_code,
                    (*vid, *created_at),
                    self.known_at,
                )?;
                posted_legs_digest = fold_entity_entry_contributions(
                    posted_legs_digest,
                    &self.spec,
                    *created_at,
                    *vid,
                    entry,
                )?;
            }
        }
        let cells: Vec<EntityCell> = cells.into_values().collect();
        let pending: Vec<EntityCell> = pending.into_values().collect();
        let fold_digest = digest_of(
            period_code,
            &cells,
            &pending,
            watermark,
            posted_legs_digest,
            &pending_holds,
        )?;
        Ok(EntityFold {
            period: period_code.to_string(),
            known_at: self.known_at,
            cells,
            pending,
            watermark,
            fold_digest,
        })
    }
}

/// The per-entity fold of `period_code` at `known_at` (head when `None`):
/// posted legs and unresolved holds, keyed `(account, unit, period,
/// entity)`, with the same watermark rule as the plain fold.
pub fn fold_period_by_entity<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
    known_at: Option<CommitSeq>,
) -> Result<EntityFold, RegisterError> {
    let seq = resolve_known_at(db, known_at)?;
    period_at(db, book, period_code, seq)?;
    EntityJournal::read(db, None, book, seq)?.fold(period_code)
}

/// One posted cell by legal entity: the debits and credits of the legs a
/// fold selected for one `(entity, account, unit)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityBalance {
    pub entity: Option<String>,
    pub account: VId,
    pub unit_id: u32,
    pub debits: i128,
    pub credits: i128,
}

/// Posted stock by legal entity through `through` at `known_at`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityStock {
    pub known_at: CommitSeq,
    pub through: DateDay,
    /// Ordered by `(entity, account, unit)`.
    pub cells: Vec<EntityBalance>,
}

/// Posted movement by legal entity within `periods` at `known_at`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityActivity {
    pub known_at: CommitSeq,
    /// The selected periods, sorted.
    pub periods: Vec<String>,
    /// Ordered by `(entity, account, unit)`.
    pub cells: Vec<EntityBalance>,
}

type EntitySums = BTreeMap<(Option<String>, VId, u32), (i128, i128)>;

fn add_legs(
    sums: &mut EntitySums,
    spec: &BookSpec,
    entry: &Entry,
    (vid, recorded_at): (VId, CommitSeq),
    known_at: CommitSeq,
    periods: &[String],
    through: Option<DateDay>,
) -> Result<(), RegisterError> {
    for leg in &entry.proposal.legs {
        let entity = entity_of(spec, leg);
        let slot = sums
            .entry((entity.clone(), leg.account_ref, leg.amount.unit.0))
            .or_insert((0, 0));
        let side = match leg.side {
            Side::Debit => &mut slot.0,
            Side::Credit => &mut slot.1,
        };
        capacity_add(side, leg.amount.mantissa, |accumulated| RegisterCapacity {
            account: leg.account_ref,
            unit_id: leg.amount.unit.0,
            functional: false,
            pending: false,
            side: leg.side,
            periods: periods.to_vec(),
            effective_through: through,
            by_entity: true,
            entity,
            source: entry.entry_ref(vid),
            recorded_at,
            known_at,
            accumulated,
            incoming: leg.amount.mantissa,
        })?;
    }
    Ok(())
}

fn balances(sums: EntitySums) -> Vec<EntityBalance> {
    sums.into_iter()
        .map(
            |((entity, account, unit_id), (debits, credits))| EntityBalance {
                entity,
                account,
                unit_id,
                debits,
                credits,
            },
        )
        .collect()
}

/// The posted stock of every legal entity through `day` at `known_at` (head
/// when `None`): the legs [`crate::balance_as_of`] folds into its posted
/// columns (effective on or before `day`; pending holds, released or not,
/// excluded), keyed one dimension finer by each leg's entity. Per (account,
/// unit) the cells sum to that fold's posted debits and credits.
pub fn stock_by_entity<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    day: DateDay,
    known_at: Option<CommitSeq>,
) -> Result<EntityStock, RegisterError> {
    stock_fold(db, book, day, known_at, |_, _, _| Ok(()))
}

/// [`stock_by_entity`], showing `visit` each entry it folds, in fold order.
fn stock_fold<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    day: DateDay,
    known_at: Option<CommitSeq>,
    mut visit: impl FnMut(&BookSpec, (VId, CommitSeq), &Entry) -> Result<(), RegisterError>,
) -> Result<EntityStock, RegisterError> {
    let seq = resolve_known_at(db, known_at)?;
    let spec = book_spec(db, seq)?;
    let mut sums = EntitySums::new();
    for (vid, entry, recorded_at) in &entries_at(db, book, seq)? {
        if entry.proposal.legs.is_empty()
            || entry.proposal.class == EntryClass::PENDING
            || entry.proposal.effective_date > day
        {
            continue;
        }
        add_legs(
            &mut sums,
            &spec,
            entry,
            (*vid, *recorded_at),
            seq,
            &[],
            Some(day),
        )?;
        visit(&spec, (*vid, *recorded_at), entry)?;
    }
    Ok(EntityStock {
        known_at: seq,
        through: day,
        cells: balances(sums),
    })
}

/// The posted movement of every legal entity within `periods` at `known_at`
/// (head when `None`): the legs [`crate::period_activity_excluding_classes`]
/// folds into its posted columns (the entries of those periods, outside the
/// excluded classes and their reversals; pending holds excluded), keyed one
/// dimension finer by each leg's entity. Per (account, unit) the cells sum to
/// that fold's posted debits and credits.
pub fn period_activity_by_entity<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
    excluded_classes: &[EntryClass],
) -> Result<EntityActivity, RegisterError> {
    let seq = resolve_known_at(db, known_at)?;
    let periods = crate::select_periods(db, book, periods, seq)?;
    let spec = book_spec(db, seq)?;
    let entries = entries_at(db, book, seq)?;
    let by_id: BTreeMap<_, _> = if excluded_classes.is_empty() {
        BTreeMap::new()
    } else {
        entries
            .iter()
            .map(|(vid, entry, at)| (*vid, (entry, *at)))
            .collect()
    };
    let mut sums = EntitySums::new();
    for (vid, entry, recorded_at) in &entries {
        if entry.proposal.legs.is_empty()
            || entry.proposal.class == EntryClass::PENDING
            || periods.binary_search(&entry_period(book, entry)?).is_err()
            || !crate::accounting_class_included(
                db,
                book,
                seq,
                (*vid, entry),
                &by_id,
                excluded_classes,
            )?
        {
            continue;
        }
        add_legs(
            &mut sums,
            &spec,
            entry,
            (*vid, *recorded_at),
            seq,
            &periods,
            None,
        )?;
    }
    Ok(EntityActivity {
        known_at: seq,
        periods,
        cells: balances(sums),
    })
}

/// `(account, unit) → (debits, credits)`.
type AccountSums = BTreeMap<(VId, u32), (i128, i128)>;

/// What `verify_entities` found for one period.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityVerification {
    pub period: String,
    pub known_at: CommitSeq,
    pub cells_checked: usize,
    pub entries_checked: usize,
    pub fold_digest: [u8; 32],
    pub findings: Vec<String>,
}

impl EntityVerification {
    #[must_use]
    pub fn is_green(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Refold the per-entity register of `period_code` and prove it against
/// the journal (FA-INV-01 `per-entity`, FA-INV-04): per (account, unit) the
/// entity cells sum exactly to the plain fold's cell (posted and pending);
/// every committed entry of the period balances per `(unit, entity)`; in a
/// multi-entity book every leg names a declared entity. Findings are drift,
/// never corrections.
pub fn verify_entities<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
    known_at: Option<CommitSeq>,
) -> Result<EntityVerification, RegisterError> {
    EntityReads::new(db, None, book, &[period_code], known_at).verify(period_code)
}

/// [`verify_entities`] for each of `periods`, in order, from one read and
/// decode of the journal for all of them (fa-p35t): each result is the one
/// verifying that period alone returns, and the results stop after the first
/// error, as a loop over the periods stops.
pub fn verify_entities_each<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    periods: &[&str],
    known_at: Option<CommitSeq>,
) -> Vec<Result<EntityVerification, RegisterError>> {
    let mut reads = EntityReads::new(db, Some(cx), book, periods, known_at);
    let mut results = Vec::with_capacity(periods.len());
    for period in periods {
        let result = reads.verify(period);
        let failed = result.is_err();
        results.push(result);
        if failed {
            break;
        }
    }
    results
}

/// What one entity verification reads of the book, held for all its periods.
struct EntityReads<'a, V: asupersync::fs::Vfs + Clone> {
    db: &'a Database<V>,
    cx: Option<&'a QueryCx>,
    book: &'a BookContext,
    periods: &'a [&'a str],
    known_at: Option<CommitSeq>,
    /// The journal, and the plain register of each period folded from it.
    journal: Option<(EntityJournal, PeriodFolds)>,
    account_types: BTreeMap<VId, AccountType>,
}

impl<'a, V: asupersync::fs::Vfs + Clone> EntityReads<'a, V> {
    fn new(
        db: &'a Database<V>,
        cx: Option<&'a QueryCx>,
        book: &'a BookContext,
        periods: &'a [&'a str],
        known_at: Option<CommitSeq>,
    ) -> Self {
        Self {
            db,
            cx,
            book,
            periods,
            known_at,
            journal: None,
            account_types: BTreeMap::new(),
        }
    }

    fn verify(&mut self, period_code: &str) -> Result<EntityVerification, RegisterError> {
        let (db, book) = (self.db, self.book);
        report_checkpoint(self.cx)?;
        let seq = resolve_known_at(db, self.known_at)?;
        period_at(db, book, period_code, seq)?;
        if self.journal.is_none() {
            let journal = EntityJournal::read(db, self.cx, book, seq)?;
            // An undeclared period ends the results: none after it is folded.
            let declared = self
                .periods
                .iter()
                .copied()
                .take_while(|period| period_at(db, book, period, seq).is_ok())
                .collect();
            let plain = folds_at(db, book, &declared, seq, Some(&journal.entries));
            self.journal = Some((journal, plain));
        }
        let Some((journal, folds)) = &self.journal else {
            return Err(KernelError::Corrupt("the journal was not read".into()).into());
        };
        // Before the plain register: of a cell that is too large, only this
        // fold can say which entity it belongs to.
        let by_entity = journal.fold(period_code)?;
        let alone;
        let plain = if let Some(Ok((fold, _))) = folds.get(period_code) {
            fold
        } else {
            alone = fold_period_at(db, book, period_code, Some(seq))?;
            &alone
        };
        let account_types = &mut self.account_types;
        verify_period_by_entity(book, journal, &by_entity, plain, |account| {
            if let Some(known) = account_types.get(&account) {
                return Ok(*known);
            }
            let row = fa_journal::op_witness::vertex_at(db, account, seq)?.ok_or_else(|| {
                KernelError::Corrupt(format!("missing account {account:?} at sequence {}", seq.0))
            })?;
            let read = AccountType(AccountRow::decode(&row)?.account_type);
            account_types.insert(account, read);
            Ok(read)
        })
    }
}

/// Prove the per-entity register of one period, folded from `journal`, against
/// its `plain` register and the entries themselves. `type_of` answers for an
/// account as known at the journal's sequence.
fn verify_period_by_entity(
    book: &BookContext,
    journal: &EntityJournal,
    by_entity: &EntityFold,
    plain: &Fold,
    mut type_of: impl FnMut(VId) -> Result<AccountType, RegisterError>,
) -> Result<EntityVerification, RegisterError> {
    let period_code = plain.period.as_str();
    let spec = &journal.spec;
    let mut findings = Vec::new();
    let sum = |column: &[EntityCell]| -> Result<AccountSums, RegisterError> {
        let mut out = AccountSums::new();
        for c in column {
            let slot = out.entry((c.key.account, c.key.unit_id)).or_insert((0, 0));
            slot.0 = slot
                .0
                .checked_add(c.debits)
                .ok_or(RegisterError::Overflow)?;
            slot.1 = slot
                .1
                .checked_add(c.credits)
                .ok_or(RegisterError::Overflow)?;
        }
        Ok(out)
    };
    for (name, entity_cells, plain_cells) in [
        ("posted", &by_entity.cells, &plain.cells),
        ("pending", &by_entity.pending, &plain.pending),
    ] {
        let summed = sum(entity_cells)?;
        let expected: AccountSums = plain_cells
            .iter()
            .map(|c| ((c.key.account, c.key.unit_id), (c.debits, c.credits)))
            .collect();
        if summed != expected {
            findings.push(format!(
                "{name} entity cells of `{period_code}` do not sum to the plain register"
            ));
        }
    }
    let mut entries_checked = 0usize;
    for (vid, entry, _) in journal.entries_of(period_code) {
        entries_checked += 1;
        let allows_single_sided_class = matches!(
            entry.proposal.class,
            EntryClass::ORIGINAL
                | EntryClass::ADJUSTING
                | EntryClass::REVERSAL
                | EntryClass::MIGRATION
        );
        let mut totals: BTreeMap<(u8, u32, Option<String>), (i128, i128)> = BTreeMap::new();
        for leg in &entry.proposal.legs {
            if spec.entities.len() > 1 && leg_entity(spec, leg).is_none() {
                findings.push(format!(
                    "entry {:032x} has a leg naming no declared legal entity",
                    vid.0
                ));
            }
            let account_type = type_of(leg.account_ref)?;
            let partition = if account_type.is_balanced_memo() {
                1u8
            } else if account_type.is_statistical() {
                if allows_single_sided_class
                    && book
                        .units
                        .get(leg.amount.unit)
                        .is_some_and(fa_money::Unit::allows_single_sided)
                {
                    continue;
                }
                2u8
            } else {
                0u8
            };
            let slot = totals
                .entry((partition, leg.amount.unit.0, entity_of(spec, leg)))
                .or_insert((0, 0));
            let side = match leg.side {
                Side::Debit => &mut slot.0,
                Side::Credit => &mut slot.1,
            };
            *side = side
                .checked_add(leg.amount.mantissa)
                .ok_or(RegisterError::Overflow)?;
        }
        for ((_, unit, entity), (d, c)) in totals {
            if d != c {
                findings.push(format!(
                    "entry {:032x} is unbalanced for entity {:?} in unit {unit}",
                    vid.0, entity
                ));
            }
        }
    }
    Ok(EntityVerification {
        period: period_code.to_string(),
        known_at: by_entity.known_at,
        cells_checked: by_entity.cells.len() + by_entity.pending.len(),
        entries_checked,
        fold_digest: by_entity.fold_digest,
        findings,
    })
}

/// A `RegisterEquals` claim (plan §9.4): the posted net of one per-entity
/// cell, in debit sign: what one period moved the account by, not its balance
/// ([`closing_balance`] evaluates that). Bound to the fold digest at the
/// sequence it was evaluated at — immutable, so it can never become false;
/// drift is a separate head-following comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterEquals {
    pub cell_key: EntityCellKey,
    pub amount: Amount,
    /// The last day of the cell's period.
    pub as_of_effective: DateDay,
    pub evaluated_known_at: CommitSeq,
    pub fold_digest: [u8; 32],
}

/// The cell's posted net in debit sign (`0` for an untouched cell).
fn net_of(fold: &EntityFold, key: &EntityCellKey) -> Result<i128, RegisterError> {
    match fold.cell(key) {
        Some(c) => c
            .debits
            .checked_sub(c.credits)
            .ok_or(RegisterError::Overflow),
        None => Ok(0),
    }
}

/// The cell a claim for `key` is about, in the book as known at `at`: an
/// account that is or was a posting leaf, a unit it accepts, and the entity
/// its legs carry. A leg of a
/// book that declares entities always belongs to one, so a key naming none
/// means the only one, and is refused where there are several. A key no leg
/// can have is refused, never folded: it would net to zero, and "0.00" would
/// be true of any account (fa-wuvw).
fn claimable_cell<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    key: &EntityCellKey,
    at: CommitSeq,
) -> Result<EntityCellKey, RegisterError> {
    let (_, entity) = claimable(
        db,
        book,
        key.account,
        UnitId(key.unit_id),
        key.entity.as_deref(),
        at,
    )?;
    Ok(EntityCellKey {
        entity,
        ..key.clone()
    })
}

/// [`claimable_cell`]'s rule for any claim about `account` in `unit`: the
/// account, and the entity its legs carry when `entity` is asked for.
fn claimable<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    account: VId,
    unit: UnitId,
    entity: Option<&str>,
    at: CommitSeq,
) -> Result<(AccountRow, Option<String>), RegisterError> {
    let refuse = |refusal| RegisterError::Missing(Box::new(refusal));
    let row = db
        .vertex_at(account, at)?
        .filter(|row| row.labels.contains(&label::ACCOUNT))
        .ok_or_else(|| refuse(Refusal::unknown_account(account, at)))?;
    let account = AccountRow::decode(&row)?;
    // A leaf promoted to a summary keeps the postings it had, and the trial
    // balance keeps showing them under its own code.
    let was_leaf = AccountEffectivity::decode_from_row(&row)?
        .promoted_on
        .is_some();
    if !account.is_leaf && !was_leaf {
        return Err(refuse(
            Refusal::new(
                code::NOT_A_LEAF,
                exit::REFUSAL,
                format!(
                    "account {} {} is a summary account: no entry posts to it, so it has no balance of its own to assert",
                    account.code, account.name
                ),
                "plan §4.3 (only leaves accept legs); §9.4 (a RegisterEquals names one register cell)",
                format!(
                    "assert the balance of a leaf under `{}` (fa chart list --json lists them)",
                    account.code
                ),
            )
            .at("account", account.code.clone()),
        ));
    }
    if !admits_unit(book, &account, unit) {
        let mut posted = book.unit_code(unit);
        let accepted = match account.unit_policy {
            // Two precision versions of one unit share a code: name both.
            UnitPolicy::Single(only) if book.unit_code(only) == posted => {
                posted = versioned(book, unit);
                versioned(book, only)
            }
            UnitPolicy::Single(only) => book.unit_code(only),
            UnitPolicy::AnyCurrency => "any currency".to_string(),
            UnitPolicy::AnyUnit => "any unit".to_string(),
        };
        return Err(refuse(
            Refusal::new(
                code::UNIT_POLICY,
                exit::REFUSAL,
                format!(
                    "account {} {} accepts {accepted}: no entry posts {posted} to it, so it has no such balance to assert",
                    account.code, account.name
                ),
                "plan §4.3 unit_policy; §9.4 (a RegisterEquals names one register cell)",
                format!("assert the balance in a unit the account accepts ({accepted})"),
            )
            .at("account", account.code.clone()),
        ));
    }
    let spec = book_spec(db, at)?;
    let codes: Vec<&str> = spec.entities.iter().map(|e| e.code.as_str()).collect();
    let entity = match (entity, codes.as_slice()) {
        (None, []) => None,
        (None, [only]) => Some((*only).to_string()),
        (None, several) => {
            return Err(refuse(
                Refusal::new(
                    code::DIMENSION_MISSING,
                    exit::REFUSAL,
                    format!(
                        "account {} {}: this book declares {} legal entities ({}), so a balance is asserted for one of them",
                        account.code,
                        account.name,
                        several.len(),
                        several.join(", ")
                    ),
                    "plan §4.1, §5.2 (legal_entity is a mandatory balancing dimension in a multi-entity book); §9.4",
                    format!("name the legal entity: --entity {}", several.join(" or --entity ")),
                )
                .at("account", account.code.clone()),
            ));
        }
        (Some(named), declared) if declared.contains(&named) => Some(named.to_string()),
        (Some(named), declared) => {
            return Err(refuse(Refusal::undeclared_entity(named, declared)));
        }
    };
    Ok((account, entity))
}

/// A unit's code with its version ("USD@v0"), as `Amount::parse` reads it.
fn versioned(book: &BookContext, unit: UnitId) -> String {
    book.units.get(unit).map_or_else(
        || book.unit_code(unit),
        |u| format!("{}@v{}", u.code, u.version),
    )
}

/// Evaluate a `ClosingBalance` claim (plan §9.4, fa-doxv): what `account`
/// holds in `unit` for `entity` at the end of `day`, as known at `known_at`
/// (head when `None`): debits minus credits of every posting effective on or
/// before `day`, the net [`crate::balance_as_of`] shows. Postings in an
/// earlier precision version of `unit` count at their exact scale conversion,
/// as they do in a trial balance; postings in a later one cannot be stated in
/// `unit`, so the claim is refused rather than made without them.
pub fn closing_balance<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    account: VId,
    unit: UnitId,
    entity: Option<&str>,
    day: DateDay,
    known_at: Option<CommitSeq>,
) -> Result<ClosingBalanceClaim, RegisterError> {
    let at = resolve_known_at(db, known_at)?;
    let (row, entity) = claimable(db, book, account, unit, entity, at)?;
    let mut legs = [0u8; 32];
    let stock = stock_fold(
        db,
        book,
        day,
        Some(at),
        |spec, (vid, recorded_at), entry| {
            legs = fold_entity_entry_contributions(legs, spec, recorded_at, vid, entry)?;
            Ok(())
        },
    )?;
    let code_of = |u: UnitId| book.units.get(u).map(|u| u.code.as_str());
    let mut net = 0i128;
    for cell in &stock.cells {
        let held = UnitId(cell.unit_id);
        if cell.account != account
            || cell.entity != entity
            || (held != unit && code_of(held) != code_of(unit))
        {
            continue;
        }
        let Some(factor) = version_factor(db, book, held, unit, at)? else {
            return Err(RegisterError::Missing(Box::new(
                Refusal::new(
                    code::UNIT_SUPERSEDED,
                    exit::REFUSAL,
                    format!(
                        "account {} {} also has postings in {} by {day}, so its balance cannot be stated in {}",
                        row.code,
                        row.name,
                        versioned(book, held),
                        versioned(book, unit)
                    ),
                    "plan §4.4 (a balance over several precision versions of a unit is stated in the latest); §9.4",
                    format!("state the balance in {}", versioned(book, held)),
                )
                .at("account", row.code.clone()),
            )));
        };
        net = cell
            .debits
            .checked_sub(cell.credits)
            .and_then(|n| n.checked_mul(factor))
            .and_then(|n| net.checked_add(n))
            .ok_or(RegisterError::Overflow)?;
    }
    Ok(ClosingBalanceClaim {
        account,
        entity,
        balance: Amount::new(unit, net),
        as_of_effective: day,
        evaluated_known_at: at,
        fold_digest: stock_digest(&stock, legs)?,
    })
}

/// The last day `period` includes: the day its trial balance runs through.
pub fn period_last_day<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period: &str,
    at: CommitSeq,
) -> Result<DateDay, RegisterError> {
    period_at(db, book, period, at)?
        .end
        .0
        .checked_sub(1)
        .map(DateDay)
        .ok_or(RegisterError::Overflow)
}

/// How many minor units of `unit` one minor unit of `held` is, where the two
/// are precision versions of one unit; `None` when `held` is the later one.
fn version_factor<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    held: UnitId,
    unit: UnitId,
    at: CommitSeq,
) -> Result<Option<i128>, RegisterError> {
    if held == unit {
        return Ok(Some(1));
    }
    let version = |u: UnitId| book.units.get(u).map(|u| u.version);
    if version(held) > version(unit) {
        return Ok(None);
    }
    fa_journal::read_unit_evolution_at(db, book.book_id, &book.units, at)?
        .scale_chain(held, unit)
        .map(|(factor, _)| Some(factor))
        .ok_or(RegisterError::Overflow)
}

/// `H(domain ‖ i32 day ‖ legs ‖ list(cells))` over a whole stock fold.
fn stock_digest(stock: &EntityStock, legs: [u8; 32]) -> Result<[u8; 32], RegisterError> {
    let mut w = Writer::new();
    w.i32(stock.through.0).fixed(&legs);
    w.list(&stock.cells, |w, c| {
        w.u128(c.account.0)
            .u32(c.unit_id)
            .opt(c.entity.as_ref(), |w, e| {
                w.str(e);
            })
            .i128(c.debits)
            .i128(c.credits);
    });
    let mut h = Hasher::new();
    h.update(ENTITY_STOCK_DIGEST_DOMAIN);
    h.update(&w.finish().map_err(RegisterError::Encoding)?);
    Ok(h.finalize().0)
}

/// Evaluate a `RegisterEquals` claim for `key` at `known_at` (head when
/// `None`): its value and the fold digest it is bound to. The claim names
/// the cell [`claimable_cell`] decided on.
pub fn register_equals<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    key: &EntityCellKey,
    known_at: Option<CommitSeq>,
) -> Result<RegisterEquals, RegisterError> {
    let at = resolve_known_at(db, known_at)?;
    let cell_key = claimable_cell(db, book, key, at)?;
    let fold = fold_period_by_entity(db, book, &key.period, Some(at))?;
    Ok(RegisterEquals {
        amount: Amount::new(UnitId(key.unit_id), net_of(&fold, &cell_key)?),
        cell_key,
        as_of_effective: period_last_day(db, book, &key.period, at)?,
        evaluated_known_at: fold.known_at,
        fold_digest: fold.fold_digest,
    })
}

/// Why a claim about `key`'s cell would not state what the account moved in
/// that period: a cell holds one precision version of a unit, and the account
/// moved in another one too, or only there. `None` when it did not, or when
/// the cell cannot be evaluated, which the caller finds out by itself.
///
/// Asked when a claim is recorded. A recorded claim stays what it was, a true
/// or false statement about its one cell.
pub(crate) fn moved_in_other_version<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    key: &EntityCellKey,
    at: CommitSeq,
) -> Result<Option<Refusal>, RegisterError> {
    let unit = UnitId(key.unit_id);
    let others: Vec<UnitId> = match book.units.get(unit) {
        Some(claimed) => book
            .units
            .iter()
            .filter(|(id, other)| *id != unit && other.code == claimed.code)
            .map(|(id, _)| id)
            .collect(),
        None => Vec::new(),
    };
    if others.is_empty() {
        return Ok(None);
    }
    let fold = match fold_period_by_entity(db, book, &key.period, Some(at)) {
        Ok(fold) => fold,
        Err(RegisterError::Missing(_) | RegisterError::InvalidSelection(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let moved = |unit: UnitId| {
        fold.cell(&EntityCellKey {
            unit_id: unit.0,
            ..key.clone()
        })
        .is_some()
    };
    let Some(other) = others.into_iter().find(|other| moved(*other)) else {
        return Ok(None);
    };
    let Some(row) = db.vertex_at(key.account, at)? else {
        return Ok(None);
    };
    let account = AccountRow::decode(&row)?;
    let (claimed, other) = (versioned(book, unit), versioned(book, other));
    let (what, fix) = if moved(unit) {
        (
            format!("in both {other} and {claimed}, so neither alone states its movement"),
            "assert the closing balance with `fa assert-balance`, without --activity: it counts every version of the unit".to_string(),
        )
    } else {
        (
            format!("in {other}, not in {claimed}"),
            format!("state the movement in {other}: --balance \"<amount> {other}\""),
        )
    };
    Ok(Some(
        Refusal::new(
            code::UNIT_SUPERSEDED,
            exit::REFUSAL,
            format!(
                "account {} {} moved {what} in {}",
                account.code, account.name, key.period
            ),
            "plan §4.4 (precision versions of a unit are separate register cells); §9.4 (a RegisterEquals names one register cell)",
            fix,
        )
        .at("account", account.code),
    ))
}

/// Recheck a claim at its own sequence: true iff refolding there yields the
/// same value, effective date, and fold digest the claim binds.
pub fn check_register_equals<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    claim: &RegisterEquals,
) -> Result<bool, RegisterError> {
    let at = resolve_known_at(db, Some(claim.evaluated_known_at))?;
    if claimable_cell(db, book, &claim.cell_key, at)? != claim.cell_key {
        return Ok(false);
    }
    let fold = fold_period_by_entity(db, book, &claim.cell_key.period, Some(at))?;
    let expected_effective = period_last_day(db, book, &claim.cell_key.period, at)?;
    Ok(fold.fold_digest == claim.fold_digest
        && claim.as_of_effective == expected_effective
        && net_of(&fold, &claim.cell_key)? == claim.amount.mantissa
        && claim.amount.unit == UnitId(claim.cell_key.unit_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fold_entries;
    use fa_journal::genesis::LegalEntitySpec;
    use fa_model::{
        EntryOrigin, EntryPayload, Erasable, Id128, LEGAL_ENTITY_DIMENSION, Oid, SealKey,
        SymbolTable, entity_value_vid,
    };
    use fa_money::UnitRegistry;
    use fa_time::FiscalCalendar;

    fn book() -> BookContext {
        BookContext {
            book_id: Id128([0x31; 16]),
            calendar: FiscalCalendar::monthly("entity-findings", 1, 1).unwrap(),
            units: UnitRegistry::with_defaults(),
            seal_key: SealKey([0x32; 32]),
            symbols: SymbolTable::compiled(),
        }
    }

    /// 5.00 USD whose debit names the first of `entities` and whose credit
    /// names the second.
    fn entry(book: &BookContext, key: &str, date: DateDay, entities: [Option<&str>; 2]) -> Entry {
        let usd = book.units.lookup("USD").unwrap();
        let legs: Vec<LegPayload> = [Side::Debit, Side::Credit]
            .into_iter()
            .zip([VId(100), VId(200)])
            .zip(entities)
            .map(|((side, account), entity)| {
                let mut leg = LegPayload::simple(side, account, Amount::new(usd, 500));
                leg.dimension_set = entity
                    .map(|code| (LEGAL_ENTITY_DIMENSION, entity_value_vid(book.book_id, code)))
                    .into_iter()
                    .collect();
                leg
            })
            .collect();
        EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id: book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: date,
            document_date: None,
            description: Erasable::seal(
                &key.to_string(),
                None,
                &book.seal_key,
                [0x33; 32],
                [0x34; 24],
            ),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.as_bytes().to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x35; 32]),
                intent_kind: 1,
            },
            principal_ref: VId(300),
            session_ref: None,
            evidence: Vec::new(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            tags: Vec::new(),
            extensions: Vec::new(),
        }
        .seal(Vec::new(), None)
        .unwrap()
    }

    /// The kernel admits none of these entries, so no committed book can show
    /// the findings: the journal here is made by hand. Every period is judged
    /// from the one journal, and each finding stands only in its own.
    #[test]
    fn an_entity_finding_is_reported_in_its_own_period() {
        let book = book();
        let usd = book.units.lookup("USD").unwrap();
        let legal_entity = |code: &str| LegalEntitySpec {
            code: code.into(),
            name: code.into(),
            functional_unit: usd,
        };
        let spec = BookSpec {
            book_id: book.book_id,
            name: "Two entities".into(),
            base_unit: usd,
            calendar: book.calendar.clone(),
            time_zone_policy: None,
            entities: vec![legal_entity("US"), legal_entity("EU")],
            opening_date: None,
        };
        let day = |month| DateDay::from_ymd(2026, month, 10).unwrap();
        let entries = vec![
            (
                VId(1),
                entry(&book, "within", day(3), [Some("US"), Some("US")]),
                CommitSeq(1),
            ),
            (
                VId(2),
                entry(&book, "across", day(4), [Some("US"), Some("EU")]),
                CommitSeq(2),
            ),
            (
                VId(3),
                entry(&book, "nameless", day(5), [None, None]),
                CommitSeq(3),
            ),
        ];
        let periods: Vec<String> = entries
            .iter()
            .map(|(_, entry, _)| entry_period(&book, entry).unwrap())
            .collect();
        let head = CommitSeq(3);
        let mut plain = fold_entries(
            &book,
            &entries,
            &periods.iter().map(String::as_str).collect(),
            head,
        )
        .unwrap();
        let journal = EntityJournal::of(&book, spec, entries, head).unwrap();
        let verify = |plain: &Fold| {
            let by_entity = journal.fold(&plain.period).unwrap();
            verify_period_by_entity(&book, &journal, &by_entity, plain, |_| {
                Ok(AccountType::ASSET)
            })
            .unwrap()
        };

        let within = verify(&plain[&periods[0]].0);
        assert!(within.is_green(), "{:?}", within.findings);
        assert_eq!((within.entries_checked, within.cells_checked), (1, 2));

        let across = verify(&plain[&periods[1]].0);
        assert_eq!(across.entries_checked, 1);
        let unbalanced = |entity: &str| {
            format!(
                "entry {:032x} is unbalanced for entity {:?} in unit {}",
                2,
                Some(entity),
                usd.0
            )
        };
        assert_eq!(across.findings, [unbalanced("EU"), unbalanced("US")]);

        let nameless = verify(&plain[&periods[2]].0);
        let unnamed = format!("entry {:032x} has a leg naming no declared legal entity", 3);
        assert_eq!(nameless.findings, [unnamed.clone(), unnamed]);

        // A plain register that says something else than the entity cells.
        let altered = &mut plain.get_mut(&periods[0]).unwrap().0;
        altered.cells[0].debits = 501;
        assert_eq!(
            verify(altered).findings,
            [format!(
                "posted entity cells of `{}` do not sum to the plain register",
                periods[0]
            )]
        );
    }
}
