//! Functional-currency register fold (plan §5.2, §5.3; bead `fa-s3c`;
//! `FA-INV-04.functional-fold`).
//!
//! A functional-value register cell `(account, base_unit, period, legal_entity)`
//! is a deterministic fold over the committed entry payloads of a period in
//! the book's `base_unit`. Every leg in `base_unit` contributes its native
//! amount at par (`1:1`), and every foreign-currency leg contributes its
//! verified `leg.base_amount` computed under the entry's registered FX law.
//! A foreign-currency leg without its value is refused by name
//! (`FA-REF-222`), unless the same report covers the exact reversal of its
//! entry: the two come to zero at any rate (`fa_journal::unvalued`).
//! Quantities are not money and are left out and listed.

pub mod functional_maintainer;

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::entity::leg_entity;
use fa_journal::genesis::{BookContext, BookSpec};
use fa_journal::refusal::{Refusal, code, exit};
use fa_journal::rows::{book_root, bytes};
use fa_journal::unvalued::{
    FunctionalUnitRole, UnvaluedPairs, UnvaluedReading, cancelled_pairs,
    has_unvalued_foreign_money, unit_functional_role, unvalued_refusal,
};
use fa_journal::{FxLawId, FxRateDocument, FxRatePurpose, KernelError};
use fa_model::symbols::{label, property};
use fa_model::{AccountType, BaseTotals, Entry, EntryClass, EntryPayload, LegPayload, Writer};
use fa_money::rate::ArithmeticBudget;
use fa_money::{Amount, AmountError, Side, UnitId, UnitRegistry};
use fa_time::DateDay;
use fgdb::Database;
use fgdb_crypto::Hasher;
use fgdb_types::{CommitSeq, VId};

use crate::{
    DimensionFilter, EntryReadCount, PeriodOf, RegisterError, accounting_class_included,
    contribution_seq, entries_at, entries_at_counted, entry_period, migration_activations,
    period_at, resolutions, resolve_known_at,
};

/// Domain separator for functional-value register fold digests (`FA-INV-04.functional-fold`).
pub const FUNCTIONAL_FOLD_DIGEST_DOMAIN: &[u8] = b"fa:register-functional-fold:v1";
/// Domain separator binding a functional activity fold to its class exclusions.
pub const FUNCTIONAL_ACTIVITY_DIGEST_DOMAIN: &[u8] = b"fa:register-functional-activity:v1";
/// Domain separator for inception-to-date functional stock folds.
pub const FUNCTIONAL_STOCK_DIGEST_DOMAIN: &[u8] = b"fa:register-functional-stock:v1";
/// Domain separator for current-rate translation certificates (`plan §12.4`, `fa-rn6g`).
pub const TRANSLATION_CERTIFICATE_DOMAIN: &[u8] = b"fa:fx-translation-cert:v1";
/// Additive suffix of a translation certificate naming the lines that carry a
/// recorded transaction amount (`fa-zx30`). Absent when no line does, so
/// certificates without such lines keep their digest.
pub const TRANSACTION_AMOUNT_DOMAIN: &[u8] = b"fa:fx-translation-transaction-amounts:v1";
/// Domain separator for temporal-method remeasurement certificates (`plan §12.4`, `fa-rn6g`).
pub const REMEASUREMENT_CERTIFICATE_DOMAIN: &[u8] = b"fa:fx-remeasurement-cert:v1";

/// Key of a functional-currency register cell: `(account, base_unit, period, entity)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FunctionalCellKey {
    pub account: VId,
    pub unit_id: u32,
    pub period: String,
    pub entity: Option<String>,
}

/// One functional-currency register cell in the book's `base_unit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionalCell {
    pub key: FunctionalCellKey,
    pub debits: i128,
    pub credits: i128,
    pub entry_count: u64,
}

impl FunctionalCell {
    /// Checked debits minus credits in `base_unit`.
    #[must_use]
    pub fn net(&self) -> Option<i128> {
        self.debits.checked_sub(self.credits)
    }
}

/// Deterministic functional-currency fold of one period at `known_at`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionalFold {
    pub period: String,
    pub base_unit: UnitId,
    pub known_at: CommitSeq,
    pub cells: Vec<FunctionalCell>,
    pub pending: Vec<FunctionalCell>,
    pub watermark: Option<CommitSeq>,
    pub entries: u64,
    pub fold_digest: [u8; 32],
    /// Non-monetary quantity units (`Share`, `Time`, `Count`, `Commodity`)
    /// excluded from functional money totals, mapped from unit code to leg count (`fa-r8zg.32`).
    pub excluded_quantity_units: BTreeMap<String, u64>,
}

impl FunctionalFold {
    /// Look up the posted functional cell at `key`.
    #[must_use]
    pub fn cell(&self, key: &FunctionalCellKey) -> Option<&FunctionalCell> {
        self.cells.iter().find(|c| c.key == *key)
    }

    /// Total functional debits across all posted cells in this period.
    pub fn total_debits(&self) -> Result<i128, RegisterError> {
        let mut sum = 0i128;
        for cell in &self.cells {
            sum = sum
                .checked_add(cell.debits)
                .ok_or(RegisterError::Overflow)?;
        }
        Ok(sum)
    }

    /// Total functional credits across all posted cells in this period.
    pub fn total_credits(&self) -> Result<i128, RegisterError> {
        let mut sum = 0i128;
        for cell in &self.cells {
            sum = sum
                .checked_add(cell.credits)
                .ok_or(RegisterError::Overflow)?;
        }
        Ok(sum)
    }
}

/// A cumulative functional stock cell, without a period discriminator.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FunctionalStockCellKey {
    pub account: VId,
    pub unit_id: u32,
    pub entity: Option<String>,
}

/// Gross inception-to-date debits and credits in the book's functional unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionalStockCell {
    pub key: FunctionalStockCellKey,
    pub debits: i128,
    pub credits: i128,
    pub entry_count: u64,
}

impl FunctionalStockCell {
    #[must_use]
    pub fn net(&self) -> Option<i128> {
        self.debits.checked_sub(self.credits)
    }
}

/// Functional stock through an inclusive civil date at one recorded prefix.
/// Posted amounts and outstanding reservations are separate columns. Debits
/// and credits are cumulative gross contributions; their difference is stock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionalStockFold {
    pub effective_through: DateDay,
    pub base_unit: UnitId,
    pub known_at: CommitSeq,
    pub cells: Vec<FunctionalStockCell>,
    pub pending: Vec<FunctionalStockCell>,
    pub watermark: Option<CommitSeq>,
    pub entries: u64,
    pub fold_digest: [u8; 32],
    /// Non-monetary quantity units (`Share`, `Time`, `Count`, `Commodity`)
    /// excluded from functional money totals, mapped from unit code to leg count (`fa-r8zg.32`).
    pub excluded_quantity_units: BTreeMap<String, u64>,
}

impl FunctionalStockFold {
    #[must_use]
    pub fn cell(&self, key: &FunctionalStockCellKey) -> Option<&FunctionalStockCell> {
        self.cells.iter().find(|cell| cell.key == *key)
    }

    pub fn total_debits(&self) -> Result<i128, RegisterError> {
        self.cells.iter().try_fold(0i128, |sum, cell| {
            sum.checked_add(cell.debits).ok_or(RegisterError::Overflow)
        })
    }

    pub fn total_credits(&self) -> Result<i128, RegisterError> {
        self.cells.iter().try_fold(0i128, |sum, cell| {
            sum.checked_add(cell.credits).ok_or(RegisterError::Overflow)
        })
    }
}

fn entity_of(spec: &BookSpec, leg: &LegPayload) -> Option<String> {
    leg_entity(spec, leg).or_else(|| match spec.entities.as_slice() {
        [only] => Some(only.code.clone()),
        _ => None,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LegFunctionalOutcome {
    Money(i128),
    ExcludedQuantity(String),
    CancelledUnvaluedPair,
}

/// The entries that keep a report in the book's currency from being made
/// (`fa-r8zg.32`): each holds foreign money without its value in that
/// currency, and no exact reversal of it stands in the book.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnvaluedForeignEntries {
    pub known_at: CommitSeq,
    pub entries: u64,
    /// The first of them in recording order, with its class: a hold, an imported
    /// entry and an ordinary one get their value in different ways.
    pub first: Option<(VId, EntryClass)>,
}

/// Count them over the whole book at `known_at` (the head when `None`), under
/// the rule by which every functional fold refuses one: a resolved hold no
/// longer counts, a quantity never does, and an entry and its exact reversal
/// count as zero together. A report over a range that holds only one of such a
/// pair is still refused, and names both.
pub fn unvalued_foreign_entries<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    known_at: Option<CommitSeq>,
) -> Result<UnvaluedForeignEntries, RegisterError> {
    let seq = resolve_known_at(db, known_at)?;
    let spec = crate::entity::book_spec(db, seq)?;
    let entries = entries_at(db, book, seq)?;
    let resolved = resolutions(&entries)?;
    let standing: Vec<(VId, &Entry)> = entries
        .iter()
        .filter(|(vid, entry, _)| {
            entry.proposal.class != EntryClass::PENDING || !resolved.contains_key(vid)
        })
        .map(|(vid, entry, _)| (*vid, entry))
        .collect();
    let cancelled = cancelled_pairs(&spec, &book.units, &standing);
    let mut found = UnvaluedForeignEntries {
        known_at: seq,
        entries: 0,
        first: None,
    };
    // `entries_at` answers in recording order.
    for (vid, entry) in standing {
        if !cancelled.contains(&vid) && has_unvalued_foreign_money(&spec, &book.units, entry) {
            found.entries += 1;
            found.first.get_or_insert((vid, entry.proposal.class));
        }
    }
    Ok(found)
}

fn functional_leg_outcome(
    spec: &BookSpec,
    units: &UnitRegistry,
    (entry_vid, entry): (VId, &Entry),
    (ordinal, leg): (usize, &LegPayload),
    unvalued: &UnvaluedPairs,
) -> Result<LegFunctionalOutcome, RegisterError> {
    match leg.base_amount {
        Some(base) => {
            if base.unit != spec.base_unit || base.mantissa < 0 {
                return Err(RegisterError::ProjectionDrift(format!(
                    "entry {:032x} leg {ordinal} has base_amount in unit {} (mantissa {}), expected nonnegative base_unit {}",
                    entry_vid.0, base.unit.0, base.mantissa, spec.base_unit.0
                )));
            }
            if leg.amount.unit == spec.base_unit && base != leg.amount {
                return Err(RegisterError::ProjectionDrift(format!(
                    "entry {:032x} leg {ordinal} is in base_unit {} but base_amount {} != native amount {}",
                    entry_vid.0, spec.base_unit.0, base.mantissa, leg.amount.mantissa
                )));
            }
            Ok(LegFunctionalOutcome::Money(base.mantissa))
        }
        None => {
            if leg.amount.unit == spec.base_unit {
                return Ok(LegFunctionalOutcome::Money(leg.amount.mantissa));
            }
            let Some(unit) = units.get(leg.amount.unit) else {
                return Err(RegisterError::ProjectionDrift(format!(
                    "entry {:032x} leg {ordinal} uses unregistered unit {} without a functional base_amount",
                    entry_vid.0, leg.amount.unit.0
                )));
            };
            match unit_functional_role(unit.kind) {
                FunctionalUnitRole::Quantity => {
                    Ok(LegFunctionalOutcome::ExcludedQuantity(unit.spelling()))
                }
                FunctionalUnitRole::Monetary => {
                    if unvalued.cancels(entry_vid) {
                        Ok(LegFunctionalOutcome::CancelledUnvaluedPair)
                    } else {
                        Err(RegisterError::Unvalued(Box::new(unvalued_refusal(
                            UnvaluedReading::Report,
                            (entry_vid, entry),
                            (ordinal, unit),
                            (spec.base_unit, units),
                            unvalued.opposite(entry_vid),
                        ))))
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn add_functional_entry(
    cells: &mut BTreeMap<FunctionalCellKey, FunctionalCell>,
    spec: &BookSpec,
    units: &UnitRegistry,
    entry_vid: VId,
    entry: &Entry,
    period: &str,
    (recorded_at, known_at): (CommitSeq, CommitSeq),
    filter: Option<&DimensionFilter>,
    unvalued: &UnvaluedPairs,
    excluded_quantity_units: &mut BTreeMap<String, u64>,
) -> Result<(), RegisterError> {
    let mut touched = BTreeSet::new();
    let mut by_entity: BTreeMap<Option<String>, (i128, i128)> = BTreeMap::new();
    for (ordinal, leg) in entry.proposal.legs.iter().enumerate() {
        let mantissa = match functional_leg_outcome(
            spec,
            units,
            (entry_vid, entry),
            (ordinal, leg),
            unvalued,
        )? {
            LegFunctionalOutcome::Money(m) => m,
            LegFunctionalOutcome::ExcludedQuantity(unit_code) => {
                if filter.is_none_or(|f| f.admits(leg)) {
                    let count = excluded_quantity_units.entry(unit_code).or_insert(0);
                    *count = count.saturating_add(1);
                }
                continue;
            }
            LegFunctionalOutcome::CancelledUnvaluedPair => continue,
        };
        let entity = entity_of(spec, leg);
        // Entry-level entity equality remains a source law. A dimension
        // projection may select only one side, so validate before filtering.
        let entity_slot = by_entity.entry(entity.clone()).or_insert((0, 0));
        let total = match leg.side {
            Side::Debit => &mut entity_slot.0,
            Side::Credit => &mut entity_slot.1,
        };
        *total = total.checked_add(mantissa).ok_or(RegisterError::Overflow)?;
        if filter.is_some_and(|filter| !filter.admits(leg)) {
            continue;
        }
        let key = FunctionalCellKey {
            account: leg.account_ref,
            unit_id: spec.base_unit.0,
            period: period.into(),
            entity: entity.clone(),
        };
        let cell = cells.entry(key.clone()).or_insert_with(|| FunctionalCell {
            key: key.clone(),
            debits: 0,
            credits: 0,
            entry_count: 0,
        });
        let amount = match leg.side {
            Side::Debit => &mut cell.debits,
            Side::Credit => &mut cell.credits,
        };
        crate::capacity_add(amount, mantissa, |accumulated| crate::RegisterCapacity {
            account: key.account,
            unit_id: key.unit_id,
            functional: true,
            pending: entry.proposal.class == EntryClass::PENDING,
            side: leg.side,
            periods: vec![period.into()],
            effective_through: None,
            by_entity: true,
            entity: key.entity.clone(),
            source: entry.entry_ref(entry_vid),
            recorded_at,
            known_at,
            accumulated,
            incoming: mantissa,
        })?;
        touched.insert(key);
    }
    for (entity, (debits, credits)) in by_entity {
        if debits != credits {
            let label = entity.as_deref().unwrap_or("<default>");
            return Err(RegisterError::ProjectionDrift(format!(
                "entry {:032x} functional base amounts do not balance in entity `{label}`: debits {debits} != credits {credits}",
                entry_vid.0
            )));
        }
    }
    for key in touched {
        let cell = cells
            .get_mut(&key)
            .ok_or_else(|| KernelError::Corrupt("missing functional fold cell".into()))?;
        cell.entry_count = cell
            .entry_count
            .checked_add(1)
            .ok_or(RegisterError::Overflow)?;
    }
    Ok(())
}

fn fold_functional_leg_contribution(
    prev: [u8; 32],
    (commit_seq, entry, ordinal): (CommitSeq, VId, u16),
    account: VId,
    base_unit_id: u32,
    entity: Option<&String>,
    side: Side,
    base_mantissa: i128,
) -> Result<[u8; 32], RegisterError> {
    let mut w = Writer::new();
    w.fixed(&prev)
        .u64(commit_seq.0)
        .u128(entry.0)
        .u16(ordinal)
        .u128(account.0)
        .u32(base_unit_id)
        .opt(entity, |w, e| {
            w.str(e);
        })
        .u8(match side {
            Side::Debit => 0,
            Side::Credit => 1,
        })
        .i128(base_mantissa);
    let mut h = Hasher::new();
    h.update(b"fa:register-functional-leg-contribution:v1");
    h.update(&w.finish().map_err(RegisterError::Encoding)?);
    Ok(h.finalize().0)
}

#[allow(clippy::too_many_arguments)]
fn fold_functional_entry_contributions(
    mut acc: [u8; 32],
    spec: &BookSpec,
    units: &UnitRegistry,
    commit_seq: CommitSeq,
    entry_vid: VId,
    entry: &Entry,
    filter: Option<&DimensionFilter>,
    unvalued: &UnvaluedPairs,
) -> Result<[u8; 32], RegisterError> {
    for (ordinal, leg) in entry.proposal.legs.iter().enumerate() {
        if filter.is_some_and(|filter| !filter.admits(leg)) {
            continue;
        }
        let ord_u16 = u16::try_from(ordinal)
            .map_err(|_| KernelError::Corrupt("leg ordinal exceeds u16".into()))?;
        let mantissa = match functional_leg_outcome(
            spec,
            units,
            (entry_vid, entry),
            (ordinal, leg),
            unvalued,
        )? {
            LegFunctionalOutcome::Money(m) => m,
            LegFunctionalOutcome::ExcludedQuantity(_)
            | LegFunctionalOutcome::CancelledUnvaluedPair => continue,
        };
        let entity = entity_of(spec, leg);
        acc = fold_functional_leg_contribution(
            acc,
            (commit_seq, entry_vid, ord_u16),
            leg.account_ref,
            spec.base_unit.0,
            entity.as_ref(),
            leg.side,
            mantissa,
        )?;
    }
    Ok(acc)
}

/// Bind a projected fold to its exact historical value identities. The
/// unfiltered path retains every existing v1 digest byte for byte.
fn dimension_digest(
    inner: [u8; 32],
    filter: Option<&DimensionFilter>,
) -> Result<[u8; 32], RegisterError> {
    let Some(filter) = filter else {
        return Ok(inner);
    };
    let values: Vec<_> = filter.values.iter().copied().collect();
    let mut w = Writer::new();
    w.fixed(&inner)
        .u32(filter.dimension)
        .list(&values, |w, value| {
            w.u128(value.0);
        });
    let mut h = Hasher::new();
    h.update(b"fa:register-functional-dimension:v1");
    h.update(&w.finish().map_err(RegisterError::Encoding)?);
    Ok(h.finalize().0)
}

fn digest_of(
    period: &str,
    base_unit: UnitId,
    cells: &[FunctionalCell],
    pending: &[FunctionalCell],
    watermark: Option<CommitSeq>,
    posted_legs_digest: [u8; 32],
    pending_holds: &BTreeMap<(CommitSeq, VId), [u8; 32]>,
) -> Result<[u8; 32], RegisterError> {
    let mut w = Writer::new();
    w.str(period)
        .u32(base_unit.0)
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
    h.update(FUNCTIONAL_FOLD_DIGEST_DOMAIN);
    h.update(&w.finish().map_err(RegisterError::Encoding)?);
    Ok(h.finalize().0)
}

/// Fold functional-currency (`base_unit`) register cells for `period_code` at
/// `known_at` (head when `None`) (`FA-INV-04.functional-fold`).
pub fn fold_period_functional<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
    known_at: Option<CommitSeq>,
) -> Result<FunctionalFold, RegisterError> {
    fold_period_functional_excluding_classes(db, book, period_code, known_at, &[])
}

/// Fold functional activity with the same class and reversal-lineage rules as
/// [`crate::period_activity_excluding_classes`]. Excluding Closing preserves
/// operating income after year-end transfers and their exact reversals, while
/// retaining ordinary adjustments posted in a Closing-kind period. Ambiguous
/// imported Closing-period activity is refused instead of guessed.
///
/// A nonempty exclusion policy is part of the fold digest. Its order and
/// duplicates do not matter; an empty policy preserves the existing
/// [`fold_period_functional`] result and digest byte for byte.
pub fn fold_period_functional_excluding_classes<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
    known_at: Option<CommitSeq>,
    excluded_classes: &[EntryClass],
) -> Result<FunctionalFold, RegisterError> {
    literal_period_functional(
        db,
        book,
        period_code,
        known_at,
        excluded_classes,
        None,
        &mut FunctionalFoldWork::default(),
    )
}

/// Functional activity over only the tagged legs, retaining entity cells and
/// full source-entry valuation checks. The projected totals need not balance.
pub fn fold_period_functional_tagged<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
    known_at: Option<CommitSeq>,
    filter: &DimensionFilter,
) -> Result<FunctionalFold, RegisterError> {
    literal_period_functional(
        db,
        book,
        period_code,
        known_at,
        &[],
        Some(filter),
        &mut FunctionalFoldWork::default(),
    )
}

fn literal_period_functional<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
    known_at: Option<CommitSeq>,
    excluded_classes: &[EntryClass],
    filter: Option<&DimensionFilter>,
    work: &mut FunctionalFoldWork,
) -> Result<FunctionalFold, RegisterError> {
    Ok(literal_period_functional_state(
        db,
        book,
        period_code,
        FunctionalPrefix::At(known_at),
        excluded_classes,
        filter,
        work,
    )?
    .fold)
}

/// Complete continuation belongs to the projection, not the public report.
/// Keeping the contribution chain and unresolved identities lets maintenance
/// extend exactly the literal fold without retaining decoded journal entries.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FunctionalState {
    fold: FunctionalFold,
    posted_legs_digest: [u8; 32],
    pending_holds: BTreeMap<(CommitSeq, VId), [u8; 32]>,
}

/// The journal prefix a functional period is folded from.
enum FunctionalPrefix<'a> {
    /// Read here, at this sequence or at the head.
    At(Option<CommitSeq>),
    /// Already read, exactly as [`entries_at`] returns it at this sequence.
    Read(CommitSeq, &'a [(VId, Entry, CommitSeq)]),
}

fn literal_period_functional_state<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
    prefix: FunctionalPrefix<'_>,
    excluded_classes: &[EntryClass],
    filter: Option<&DimensionFilter>,
    work: &mut FunctionalFoldWork,
) -> Result<FunctionalState, RegisterError> {
    let (seq, read) = match prefix {
        FunctionalPrefix::At(known_at) => (resolve_known_at(db, known_at)?, None),
        FunctionalPrefix::Read(seq, entries) => (seq, Some(entries)),
    };
    period_at(db, book, period_code, seq)?;
    let root = db
        .vertex_at(book_root(), seq)?
        .filter(|row| row.labels.contains(&label::BOOK))
        .ok_or_else(|| {
            RegisterError::InvalidSelection(format!(
                "the book does not exist at sequence {}",
                seq.0
            ))
        })?;
    let spec = BookSpec::decode(&bytes(
        &root,
        property::FA_PAYLOAD,
        "functional book payload",
    )?)?;
    if spec.book_id != book.book_id || spec.calendar != book.calendar {
        return Err(KernelError::Corrupt(
            "functional fold context differs from the book at its selected sequence".into(),
        )
        .into());
    }
    let mut cells: BTreeMap<FunctionalCellKey, FunctionalCell> = BTreeMap::new();
    let mut pending: BTreeMap<FunctionalCellKey, FunctionalCell> = BTreeMap::new();
    let mut excluded_quantity_units: BTreeMap<String, u64> = BTreeMap::new();
    let mut watermark: Option<CommitSeq> = None;
    let mut entries_count: u64 = 0;
    let mut posted_legs_digest = [0u8; 32];
    let mut pending_holds = BTreeMap::new();

    let fetched;
    let entries = match read {
        Some(entries) => entries,
        None => {
            fetched = functional_entries(db, book, seq, work)?;
            fetched.as_slice()
        }
    };
    let resolved = resolutions(entries)?;
    let activated = migration_activations(entries)?;
    let by_id: BTreeMap<_, _> = if excluded_classes.is_empty() {
        BTreeMap::new()
    } else {
        entries
            .iter()
            .map(|(vid, entry, at)| (*vid, (entry, *at)))
            .collect()
    };

    let mut selected_entries: Vec<(VId, &Entry, CommitSeq)> = Vec::new();
    for (vid, entry, created_at) in entries {
        if entry.proposal.legs.is_empty()
            || entry_period(book, entry)? != period_code
            || filter
                .is_some_and(|filter| !entry.proposal.legs.iter().any(|leg| filter.admits(leg)))
        {
            continue;
        }
        if !accounting_class_included(db, book, seq, (*vid, entry), &by_id, excluded_classes)? {
            continue;
        }
        selected_entries.push((*vid, entry, *created_at));
    }
    let selected_pairs: Vec<(VId, &Entry)> = selected_entries
        .iter()
        .filter(|(vid, entry, _)| {
            entry.proposal.class != EntryClass::PENDING || !resolved.contains_key(vid)
        })
        .map(|(vid, entry, _)| (*vid, *entry))
        .collect();
    let unvalued = UnvaluedPairs::of(&spec, &book.units, &selected_pairs, entries);

    for (vid, entry, created_at) in selected_entries {
        let contribution = contribution_seq(entry, created_at, &activated)?;
        watermark = Some(watermark.map_or(contribution, |w| w.max(contribution)));
        if entry.proposal.class == EntryClass::PENDING {
            if let Some(release) = resolved.get(&vid) {
                watermark = Some(watermark.map_or(*release, |w| w.max(*release)));
            } else {
                add_functional_entry(
                    &mut pending,
                    &spec,
                    &book.units,
                    vid,
                    entry,
                    period_code,
                    (created_at, seq),
                    filter,
                    &unvalued,
                    &mut excluded_quantity_units,
                )?;
                let hold_digest = fold_functional_entry_contributions(
                    [0u8; 32],
                    &spec,
                    &book.units,
                    created_at,
                    vid,
                    entry,
                    filter,
                    &unvalued,
                )?;
                pending_holds.insert((created_at, vid), hold_digest);
            }
        } else {
            add_functional_entry(
                &mut cells,
                &spec,
                &book.units,
                vid,
                entry,
                period_code,
                (created_at, seq),
                filter,
                &unvalued,
                &mut excluded_quantity_units,
            )?;
            posted_legs_digest = fold_functional_entry_contributions(
                posted_legs_digest,
                &spec,
                &book.units,
                created_at,
                vid,
                entry,
                filter,
                &unvalued,
            )?;
            entries_count = entries_count
                .checked_add(1)
                .ok_or(RegisterError::Overflow)?;
        }
        if entry.proposal.class != EntryClass::PENDING || !resolved.contains_key(&vid) {
            let legs = entry
                .proposal
                .legs
                .iter()
                .filter(|leg| filter.is_none_or(|filter| filter.admits(leg)))
                .count();
            work.legs_folded = work.legs_folded.saturating_add(legs as u64);
        }
    }

    let cells: Vec<FunctionalCell> = cells.into_values().collect();
    let pending: Vec<FunctionalCell> = pending.into_values().collect();
    let fold_digest = digest_of(
        period_code,
        spec.base_unit,
        &cells,
        &pending,
        watermark,
        posted_legs_digest,
        &pending_holds,
    )?;
    let fold_digest = if excluded_classes.is_empty() {
        fold_digest
    } else {
        let classes: Vec<_> = excluded_classes
            .iter()
            .map(|class| class.0)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut w = Writer::new();
        w.fixed(&fold_digest).list(&classes, |w, class| {
            w.u16(*class);
        });
        let mut h = Hasher::new();
        h.update(FUNCTIONAL_ACTIVITY_DIGEST_DOMAIN);
        h.update(&w.finish().map_err(RegisterError::Encoding)?);
        h.finalize().0
    };

    Ok(FunctionalState {
        fold: FunctionalFold {
            period: period_code.into(),
            base_unit: spec.base_unit,
            known_at: seq,
            cells,
            pending,
            watermark,
            entries: entries_count,
            fold_digest: dimension_digest(fold_digest, filter)?,
            excluded_quantity_units,
        },
        posted_legs_digest,
        pending_holds,
    })
}

/// Actual entry-selection work for a multiperiod functional fold. Period and
/// book lookups, migration run lookups, arithmetic and contribution hashing
/// are outside these counts. A failed shared attempt and its literal retry
/// both contribute: a fallback never hides reads already performed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FunctionalFoldWork {
    /// Complete `vertices_at` selections of the recorded prefix.
    pub full_reads: usize,
    /// Vertex rows visited by those selections, including non-entry objects.
    pub vertices_read: usize,
    /// Entry payload decodes attempted, including invisible migration chunks.
    pub entries_decoded: usize,
    /// Legs added to selected posted or unresolved-pending amount columns.
    pub legs_folded: u64,
    /// Single-period retries used to preserve the literal first error.
    pub literal_fallbacks: usize,
}

fn functional_entries<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    seq: CommitSeq,
    work: &mut FunctionalFoldWork,
) -> Result<Vec<(VId, Entry, CommitSeq)>, RegisterError> {
    work.full_reads = work.full_reads.saturating_add(1);
    let mut read = EntryReadCount::default();
    let result = entries_at_counted(db, book, seq, &mut read);
    work.vertices_read = work.vertices_read.saturating_add(read.vertices_read);
    work.entries_decoded = work.entries_decoded.saturating_add(read.entries_decoded);
    result
}

#[derive(Default)]
struct FunctionalPeriod {
    cells: BTreeMap<FunctionalCellKey, FunctionalCell>,
    pending: BTreeMap<FunctionalCellKey, FunctionalCell>,
    excluded_quantity_units: BTreeMap<String, u64>,
    watermark: Option<CommitSeq>,
    entries: u64,
    posted_legs_digest: [u8; 32],
    pending_holds: BTreeMap<(CommitSeq, VId), [u8; 32]>,
}

/// Fold every requested period at one recorded prefix, reading and decoding
/// the journal once instead of once per period. Results retain the request's
/// order and duplicates, and equal the independent single-period fold byte
/// for byte, including each digest, pending column and class-exclusion policy.
/// One case has no such single-period fold: the requested periods are one
/// report, so foreign money without its value counts as zero when its exact
/// reversal lies in another of them, while either period alone refuses it.
///
/// An empty request reads nothing. A refusal of foreign money without its
/// value is returned as it is, because it names what the periods together do
/// not cover. Any other failed shared attempt falls back to the literal folds
/// in request order, preserving their first diagnostic.
///
/// This is a shared literal fold, not a maintained-register or tail-only read.
pub fn fold_periods_functional_excluding_classes<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[&str],
    known_at: Option<CommitSeq>,
    excluded_classes: &[EntryClass],
) -> Result<Vec<FunctionalFold>, RegisterError> {
    fold_periods_functional_excluding_classes_counted(
        db,
        book,
        periods,
        known_at,
        excluded_classes,
        &mut FunctionalFoldWork::default(),
    )
}

/// [`fold_periods_functional_excluding_classes`] with actual entry-selection
/// work, including failed attempts before any literal fallback.
pub fn fold_periods_functional_excluding_classes_counted<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[&str],
    known_at: Option<CommitSeq>,
    excluded_classes: &[EntryClass],
    work: &mut FunctionalFoldWork,
) -> Result<Vec<FunctionalFold>, RegisterError> {
    fold_periods_functional_filtered(db, book, periods, known_at, excluded_classes, None, work)
}

/// Dimension-selected functional activity over several periods, from one
/// authenticated entry selection. Each result is identical to the existing
/// single-period tagged fold, including its dimension-bound source digest,
/// with the one exception that [`fold_periods_functional_excluding_classes`]
/// names.
pub fn fold_periods_functional_tagged<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[&str],
    known_at: Option<CommitSeq>,
    filter: &DimensionFilter,
) -> Result<Vec<FunctionalFold>, RegisterError> {
    fold_periods_functional_filtered(
        db,
        book,
        periods,
        known_at,
        &[],
        Some(filter),
        &mut FunctionalFoldWork::default(),
    )
}

fn fold_periods_functional_filtered<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[&str],
    known_at: Option<CommitSeq>,
    excluded_classes: &[EntryClass],
    filter: Option<&DimensionFilter>,
    work: &mut FunctionalFoldWork,
) -> Result<Vec<FunctionalFold>, RegisterError> {
    if periods.is_empty() {
        return Ok(Vec::new());
    }
    let seq = resolve_known_at(db, known_at)?;
    let mut together = || -> Result<BTreeMap<&str, FunctionalFold>, RegisterError> {
        for period in periods {
            period_at(db, book, period, seq)?;
        }
        let spec = fa_journal::genesis::read_book_spec_at(db, seq)?.ok_or_else(|| {
            RegisterError::InvalidSelection(format!(
                "the book does not exist at sequence {}",
                seq.0
            ))
        })?;
        if spec.book_id != book.book_id || spec.calendar != book.calendar {
            return Err(KernelError::Corrupt(
                "functional fold context differs from the book at its selected sequence".into(),
            )
            .into());
        }
        let entries = functional_entries(db, book, seq, work)?;
        let resolved = resolutions(&entries)?;
        let activated = migration_activations(&entries)?;
        let by_id = if excluded_classes.is_empty() {
            BTreeMap::new()
        } else {
            entries
                .iter()
                .map(|(vid, entry, at)| (*vid, (entry, *at)))
                .collect()
        };
        let mut folds: BTreeMap<&str, FunctionalPeriod> = periods
            .iter()
            .map(|period| (*period, FunctionalPeriod::default()))
            .collect();
        let mut period_of = PeriodOf::new(book);
        let mut selected: Vec<(&str, VId, &Entry, CommitSeq)> = Vec::new();
        for (vid, entry, created_at) in &entries {
            if entry.proposal.legs.is_empty() {
                continue;
            }
            let period = period_of.period(entry)?;
            let Some(&period_key) = folds.get_key_value(period).map(|(k, _)| k) else {
                continue;
            };
            if filter
                .is_some_and(|filter| !entry.proposal.legs.iter().any(|leg| filter.admits(leg)))
            {
                continue;
            }
            if !accounting_class_included(db, book, seq, (*vid, entry), &by_id, excluded_classes)? {
                continue;
            }
            selected.push((period_key, *vid, entry, *created_at));
        }
        let selected_pairs: Vec<(VId, &Entry)> = selected
            .iter()
            .filter(|(_, vid, entry, _)| {
                entry.proposal.class != EntryClass::PENDING || !resolved.contains_key(vid)
            })
            .map(|(_, vid, entry, _)| (*vid, *entry))
            .collect();
        let unvalued = UnvaluedPairs::of(&spec, &book.units, &selected_pairs, &entries);

        for (period, vid, entry, created_at) in selected {
            let Some(fold) = folds.get_mut(period) else {
                continue;
            };
            let contribution = contribution_seq(entry, created_at, &activated)?;
            fold.watermark = Some(fold.watermark.map_or(contribution, |w| w.max(contribution)));
            if entry.proposal.class == EntryClass::PENDING {
                if let Some(release) = resolved.get(&vid) {
                    fold.watermark = Some(fold.watermark.map_or(*release, |w| w.max(*release)));
                } else {
                    add_functional_entry(
                        &mut fold.pending,
                        &spec,
                        &book.units,
                        vid,
                        entry,
                        period,
                        (created_at, seq),
                        filter,
                        &unvalued,
                        &mut fold.excluded_quantity_units,
                    )?;
                    let hold_digest = fold_functional_entry_contributions(
                        [0u8; 32],
                        &spec,
                        &book.units,
                        created_at,
                        vid,
                        entry,
                        filter,
                        &unvalued,
                    )?;
                    fold.pending_holds.insert((created_at, vid), hold_digest);
                }
            } else {
                add_functional_entry(
                    &mut fold.cells,
                    &spec,
                    &book.units,
                    vid,
                    entry,
                    period,
                    (created_at, seq),
                    filter,
                    &unvalued,
                    &mut fold.excluded_quantity_units,
                )?;
                fold.posted_legs_digest = fold_functional_entry_contributions(
                    fold.posted_legs_digest,
                    &spec,
                    &book.units,
                    created_at,
                    vid,
                    entry,
                    filter,
                    &unvalued,
                )?;
                fold.entries = fold.entries.checked_add(1).ok_or(RegisterError::Overflow)?;
            }
            if entry.proposal.class != EntryClass::PENDING || !resolved.contains_key(&vid) {
                let legs = entry
                    .proposal
                    .legs
                    .iter()
                    .filter(|leg| filter.is_none_or(|filter| filter.admits(leg)))
                    .count();
                work.legs_folded = work.legs_folded.saturating_add(legs as u64);
            }
        }
        folds
            .into_iter()
            .map(|(period, fold)| {
                let cells: Vec<_> = fold.cells.into_values().collect();
                let pending: Vec<_> = fold.pending.into_values().collect();
                let mut fold_digest = digest_of(
                    period,
                    spec.base_unit,
                    &cells,
                    &pending,
                    fold.watermark,
                    fold.posted_legs_digest,
                    &fold.pending_holds,
                )?;
                if !excluded_classes.is_empty() {
                    let classes: Vec<_> = excluded_classes
                        .iter()
                        .map(|class| class.0)
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    let mut w = Writer::new();
                    w.fixed(&fold_digest).list(&classes, |w, class| {
                        w.u16(*class);
                    });
                    let mut h = Hasher::new();
                    h.update(FUNCTIONAL_ACTIVITY_DIGEST_DOMAIN);
                    h.update(&w.finish().map_err(RegisterError::Encoding)?);
                    fold_digest = h.finalize().0;
                }
                Ok((
                    period,
                    FunctionalFold {
                        period: period.into(),
                        base_unit: spec.base_unit,
                        known_at: seq,
                        cells,
                        pending,
                        watermark: fold.watermark,
                        entries: fold.entries,
                        fold_digest: dimension_digest(fold_digest, filter)?,
                        excluded_quantity_units: fold.excluded_quantity_units,
                    },
                ))
            })
            .collect()
    };
    match together() {
        Ok(folds) => periods
            .iter()
            .map(|period| {
                folds.get(period).cloned().ok_or_else(|| {
                    KernelError::Corrupt("a requested functional period has no fold".into()).into()
                })
            })
            .collect(),
        Err(unvalued @ RegisterError::Unvalued(_)) => Err(unvalued),
        Err(_) => periods
            .iter()
            .map(|period| {
                work.literal_fallbacks = work.literal_fallbacks.saturating_add(1);
                literal_period_functional(
                    db,
                    book,
                    period,
                    Some(seq),
                    excluded_classes,
                    filter,
                    work,
                )
            })
            .collect(),
    }
}

/// Verify a claimed [`FunctionalFold`] by refolding the journal at
/// `claimed.known_at` and checking exact cell, watermark, and `fold_digest`
/// equality (`FA-INV-04.functional-fold`).
pub fn verify_functional_fold<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
    claimed: &FunctionalFold,
) -> Result<(), RegisterError> {
    verify_functional_fold_excluding_classes(db, book, period_code, &[], claimed)
}

/// Verify functional activity at the claimed prefix under the caller's exact
/// exclusion policy. A fold under a different policy fails verification even
/// when the resulting amounts happen to agree.
pub fn verify_functional_fold_excluding_classes<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
    excluded_classes: &[EntryClass],
    claimed: &FunctionalFold,
) -> Result<(), RegisterError> {
    let refolded = fold_period_functional_excluding_classes(
        db,
        book,
        period_code,
        Some(claimed.known_at),
        excluded_classes,
    )?;
    if refolded != *claimed {
        return Err(RegisterError::ProjectionDrift(format!(
            "functional fold drift on period `{period_code}` at seq {}: expected digest {:02x?}, got {:02x?}",
            claimed.known_at.0, refolded.fold_digest, claimed.fold_digest
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn add_functional_stock_entry(
    cells: &mut BTreeMap<FunctionalStockCellKey, FunctionalStockCell>,
    spec: &BookSpec,
    units: &UnitRegistry,
    entry_vid: VId,
    entry: &Entry,
    (recorded_at, known_at, through): (CommitSeq, CommitSeq, DateDay),
    filter: Option<&DimensionFilter>,
    unvalued: &UnvaluedPairs,
    excluded_quantity_units: &mut BTreeMap<String, u64>,
) -> Result<(), RegisterError> {
    let mut touched = BTreeSet::new();
    let mut by_entity: BTreeMap<Option<String>, (i128, i128)> = BTreeMap::new();
    for (ordinal, leg) in entry.proposal.legs.iter().enumerate() {
        let mantissa = match functional_leg_outcome(
            spec,
            units,
            (entry_vid, entry),
            (ordinal, leg),
            unvalued,
        )? {
            LegFunctionalOutcome::Money(m) => m,
            LegFunctionalOutcome::ExcludedQuantity(unit_code) => {
                if filter.is_none_or(|f| f.admits(leg)) {
                    let count = excluded_quantity_units.entry(unit_code).or_insert(0);
                    *count = count.saturating_add(1);
                }
                continue;
            }
            LegFunctionalOutcome::CancelledUnvaluedPair => continue,
        };
        let entity = entity_of(spec, leg);
        let totals = by_entity.entry(entity.clone()).or_insert((0i128, 0i128));
        let total = match leg.side {
            Side::Debit => &mut totals.0,
            Side::Credit => &mut totals.1,
        };
        *total = total.checked_add(mantissa).ok_or(RegisterError::Overflow)?;
        if filter.is_some_and(|filter| !filter.admits(leg)) {
            continue;
        }
        let key = FunctionalStockCellKey {
            account: leg.account_ref,
            unit_id: spec.base_unit.0,
            entity: entity.clone(),
        };
        let cell = cells
            .entry(key.clone())
            .or_insert_with(|| FunctionalStockCell {
                key: key.clone(),
                debits: 0,
                credits: 0,
                entry_count: 0,
            });
        let amount = match leg.side {
            Side::Debit => &mut cell.debits,
            Side::Credit => &mut cell.credits,
        };
        crate::capacity_add(amount, mantissa, |accumulated| crate::RegisterCapacity {
            account: key.account,
            unit_id: key.unit_id,
            functional: true,
            pending: entry.proposal.class == EntryClass::PENDING,
            side: leg.side,
            periods: Vec::new(),
            effective_through: Some(through),
            by_entity: true,
            entity: key.entity.clone(),
            source: entry.entry_ref(entry_vid),
            recorded_at,
            known_at,
            accumulated,
            incoming: mantissa,
        })?;
        touched.insert(key);
    }
    for (entity, (debits, credits)) in by_entity {
        if debits != credits {
            let entity = entity.as_deref().unwrap_or("<default>");
            return Err(RegisterError::ProjectionDrift(format!(
                "entry {:032x} functional stock amounts do not balance in entity `{entity}`: debits {debits} != credits {credits}",
                entry_vid.0
            )));
        }
    }
    for key in touched {
        let cell = cells
            .get_mut(&key)
            .ok_or_else(|| KernelError::Corrupt("missing functional stock cell".into()))?;
        cell.entry_count = cell
            .entry_count
            .checked_add(1)
            .ok_or(RegisterError::Overflow)?;
    }
    Ok(())
}

/// Cumulative functional stock at `effective_date <= effective_through`,
/// independent of account type or posting period (plan §5.2, §5.4, §7.5).
/// Historical valuations remain exactly as committed; newer Rate documents
/// never revalue an old leg. An unvalued foreign contribution refuses.
///
/// The effective cutoff selects a hold's original date. Any resolution visible
/// at `known_at` releases that hold, including a later-effective void, expiry,
/// or posting. A Posts resolution's legs contribute only at its own effective
/// date. This is the same two-coordinate rule as [`crate::balance_as_of`].
/// Staged or abandoned migrations are invisible; a finalized chunk's watermark
/// includes its activation commit. The source digest binds the complete native
/// entry digests, retaining valuation laws, rate references and residuals.
pub fn fold_functional_stock<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    effective_through: DateDay,
    known_at: Option<CommitSeq>,
) -> Result<FunctionalStockFold, RegisterError> {
    fold_functional_stock_filtered(db, book, effective_through, known_at, None)
}

/// Functional stock over tagged legs, with the original entry's base-law
/// checks and pending release/activation witnesses retained in full.
pub fn fold_functional_stock_tagged<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    effective_through: DateDay,
    known_at: Option<CommitSeq>,
    filter: &DimensionFilter,
) -> Result<FunctionalStockFold, RegisterError> {
    fold_functional_stock_filtered(db, book, effective_through, known_at, Some(filter))
}

fn fold_functional_stock_filtered<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    effective_through: DateDay,
    known_at: Option<CommitSeq>,
    filter: Option<&DimensionFilter>,
) -> Result<FunctionalStockFold, RegisterError> {
    let seq = resolve_known_at(db, known_at)?;
    let root = db
        .vertex_at(book_root(), seq)?
        .filter(|row| row.labels.contains(&label::BOOK))
        .ok_or_else(|| {
            RegisterError::InvalidSelection(format!(
                "the book does not exist at sequence {}",
                seq.0
            ))
        })?;
    let spec_bytes = bytes(&root, property::FA_PAYLOAD, "functional stock book payload")?;
    let spec = BookSpec::decode(&spec_bytes)?;
    if spec.book_id != book.book_id || spec.calendar != book.calendar {
        return Err(KernelError::Corrupt(
            "functional stock context differs from the book at its selected sequence".into(),
        )
        .into());
    }
    if book.units.get(spec.base_unit).is_none() {
        return Err(RegisterError::ProjectionDrift(
            "functional stock book has an unregistered base unit".into(),
        ));
    }

    fa_journal::migration::verify_run_visibility_at(db, book, seq)?;
    let entries = entries_at(db, book, seq)?;
    let resolved = resolutions(&entries)?;
    let activated = migration_activations(&entries)?;
    let mut release_sources = BTreeMap::new();
    let mut activation_sources = BTreeMap::new();
    for (vid, entry, at) in &entries {
        if entry.proposal.class == EntryClass::RESOLUTION {
            let target = entry
                .proposal
                .pending
                .as_ref()
                .and_then(|pending| pending.resolution_of)
                .ok_or_else(|| KernelError::Corrupt("resolution has no pending target".into()))?;
            release_sources.insert(target.vid, (*at, *vid, entry.entry_digest));
        }
        if let Some(fa_model::ControlPayload::MigrationControl { run_ref, kind, .. }) =
            &entry.proposal.control
            && *kind == fa_journal::migration::kind::FINALIZE
        {
            activation_sources.insert(*run_ref, (*at, *vid, entry.entry_digest));
        }
    }

    let mut cells = BTreeMap::new();
    let mut pending = BTreeMap::new();
    let mut excluded_quantity_units: BTreeMap<String, u64> = BTreeMap::new();
    let mut watermark: Option<CommitSeq> = None;
    let mut entries_count = 0u64;
    let mut source = Hasher::new();
    source.update(b"fa:register-functional-stock-sources:v1");
    let selected_stock: Vec<(VId, &Entry, CommitSeq)> = entries
        .iter()
        .filter(|(_, entry, _)| {
            !entry.proposal.legs.is_empty()
                && entry.proposal.effective_date <= effective_through
                && filter.is_none_or(|f| entry.proposal.legs.iter().any(|leg| f.admits(leg)))
        })
        .map(|(vid, entry, created_at)| (*vid, entry, *created_at))
        .collect();
    let selected_stock_pairs: Vec<(VId, &Entry)> = selected_stock
        .iter()
        .filter(|(vid, entry, _)| {
            entry.proposal.class != EntryClass::PENDING || !resolved.contains_key(vid)
        })
        .map(|(vid, entry, _)| (*vid, *entry))
        .collect();
    let unvalued = UnvaluedPairs::of(&spec, &book.units, &selected_stock_pairs, &entries);

    for (vid, entry, created_at) in selected_stock {
        let contribution = contribution_seq(entry, created_at, &activated)?;
        watermark = Some(watermark.map_or(contribution, |prior| prior.max(contribution)));
        source.update(&created_at.0.to_le_bytes());
        source.update(&vid.0.to_le_bytes());
        source.update(&entry.entry_digest);
        source.update(&contribution.0.to_le_bytes());
        let activation = match &entry.proposal.origin {
            fa_model::EntryOrigin::Migration { run_ref, .. } => {
                Some(activation_sources.get(run_ref).ok_or_else(|| {
                    KernelError::Corrupt("visible migration lacks a source activation".into())
                })?)
            }
            _ => None,
        };
        let release = if entry.proposal.class == EntryClass::PENDING {
            release_sources.get(&vid)
        } else {
            None
        };
        for witness in [activation, release] {
            match witness {
                Some((at, witness_vid, digest)) => {
                    source.update(&[1]);
                    source.update(&at.0.to_le_bytes());
                    source.update(&witness_vid.0.to_le_bytes());
                    source.update(digest);
                }
                None => {
                    source.update(&[0]);
                }
            }
        }
        if entry.proposal.class == EntryClass::PENDING {
            if let Some(release_at) = resolved.get(&vid) {
                watermark = Some(watermark.map_or(*release_at, |prior| prior.max(*release_at)));
            } else {
                add_functional_stock_entry(
                    &mut pending,
                    &spec,
                    &book.units,
                    vid,
                    entry,
                    (created_at, seq, effective_through),
                    filter,
                    &unvalued,
                    &mut excluded_quantity_units,
                )?;
            }
        } else {
            add_functional_stock_entry(
                &mut cells,
                &spec,
                &book.units,
                vid,
                entry,
                (created_at, seq, effective_through),
                filter,
                &unvalued,
                &mut excluded_quantity_units,
            )?;
            entries_count = entries_count
                .checked_add(1)
                .ok_or(RegisterError::Overflow)?;
        }
    }
    let cells: Vec<_> = cells.into_values().collect();
    let pending: Vec<_> = pending.into_values().collect();
    let mut w = Writer::new();
    w.bytes(&spec_bytes)
        .i32(effective_through.0)
        .u32(spec.base_unit.0)
        .u64(entries_count)
        .opt(watermark.as_ref(), |w, at| {
            w.u64(at.0);
        })
        .fixed(&source.finalize().0);
    for column in [&cells, &pending] {
        w.list(column, |w, cell| {
            w.u128(cell.key.account.0)
                .u32(cell.key.unit_id)
                .opt(cell.key.entity.as_ref(), |w, entity| {
                    w.str(entity);
                })
                .i128(cell.debits)
                .i128(cell.credits)
                .u64(cell.entry_count);
        });
    }
    let mut digest = Hasher::new();
    digest.update(FUNCTIONAL_STOCK_DIGEST_DOMAIN);
    digest.update(&w.finish().map_err(RegisterError::Encoding)?);
    Ok(FunctionalStockFold {
        effective_through,
        base_unit: spec.base_unit,
        known_at: seq,
        cells,
        pending,
        watermark,
        entries: entries_count,
        fold_digest: dimension_digest(digest.finalize().0, filter)?,
        excluded_quantity_units,
    })
}

/// Recompute a stock claim at its exact effective and recorded coordinates.
pub fn verify_functional_stock<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    claimed: &FunctionalStockFold,
) -> Result<(), RegisterError> {
    let actual =
        fold_functional_stock(db, book, claimed.effective_through, Some(claimed.known_at))?;
    if actual != *claimed {
        return Err(RegisterError::ProjectionDrift(format!(
            "functional stock drift through {} at seq {}",
            claimed.effective_through.render(),
            claimed.known_at.0
        )));
    }
    Ok(())
}

// =============================================================================
// FX Translation (Current-Rate Method, ASC 830-30 / IAS 21.39; plan §12.4)
// =============================================================================

/// Classification of a line item for current-rate translation (`ASC 830-30 / IAS 21.39`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TranslationItemKind {
    /// Monetary or non-monetary asset translated at the period's `PeriodClose` rate.
    Asset,
    /// Monetary or non-monetary liability translated at the period's `PeriodClose` rate.
    Liability,
    /// Contributed equity layer translated at the historical `SpotClose` rate on `originating_date`.
    ContributedEquity { originating_date: DateDay },
    /// Period revenue flow translated at the period's `PeriodAverage` rate.
    Revenue,
    /// Period expense flow translated at the period's `PeriodAverage` rate.
    Expense,
    /// Dividend declared in the period, translated at the historical `SpotClose` rate on `declaration_date`.
    Dividend { declaration_date: DateDay },
}

impl TranslationItemKind {
    const fn tag(self) -> u8 {
        match self {
            Self::Asset => 1,
            Self::Liability => 2,
            Self::ContributedEquity { .. } => 3,
            Self::Revenue => 4,
            Self::Expense => 5,
            Self::Dividend { .. } => 6,
        }
    }

    const fn historical_date(self) -> Option<DateDay> {
        match self {
            Self::ContributedEquity { originating_date } => Some(originating_date),
            Self::Dividend { declaration_date } => Some(declaration_date),
            _ => None,
        }
    }
}

/// Input line for current-rate translation (`ASC 830-30 / IAS 21.39`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranslationInputLine {
    pub account: VId,
    pub kind: TranslationItemKind,
    pub side: Side,
    pub functional_amount: Amount,
    /// For `ContributedEquity`, whether this layer was issued in the current period
    /// (used to decompose `ΔCTA` into opening-net-asset retranslation vs current-period issuance spread).
    pub is_current_period_activity: bool,
    /// The reporting amount already recorded for this exact transaction by
    /// another journal (`fa-zx30`). When present the line is not converted.
    pub transaction_amount: Option<TransactionAmount>,
}

/// A reporting-currency amount fixed by the journal that recorded the same
/// transaction in the reporting currency: an intragroup sale or balance whose
/// other side sits in a reporting-currency book (`IAS 21.39(b)`, `ASC
/// 830-30-45-10`). `evidence` commits to that source. The difference from the
/// rate the line would otherwise take stays in the translation adjustment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactionAmount {
    pub reporting: Amount,
    pub evidence: [u8; 32],
}

/// Translated line result under `TranslationCurrentRate`.
///
/// `rate_doc_commit` and `rate_purpose` always name the rate the line's kind
/// selects, which also prices the CTA decomposition. When
/// `transaction_evidence` is present the reporting amount is the recorded
/// transaction amount it commits to, not that rate's conversion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranslationLineResult {
    pub account: VId,
    pub kind: TranslationItemKind,
    pub side: Side,
    pub functional_amount: Amount,
    pub reporting_amount: Amount,
    pub rate_doc_commit: [u8; 32],
    pub rate_purpose: FxRatePurpose,
    pub transaction_evidence: Option<[u8; 32]>,
}

/// Exact component-by-component roll-forward of Cumulative Translation Adjustment (`CTA`)
/// in AOCI (`ASC 830-30-45 / IAS 21.39`, plan §12.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtaRollForwardSchedule {
    /// Prior period's ending cumulative CTA (credit-positive in `reporting_unit`).
    pub prior_cumulative_cta_credit: i128,
    /// Retranslation of opening net assets from prior closing rate to current closing rate.
    pub opening_net_assets_retranslation: i128,
    /// Spread between current-period net income at closing rate vs period average rate.
    pub period_net_income_spread: i128,
    /// Spread between current-period equity issuances / dividends at closing rate vs historical spot rate.
    pub equity_and_dividend_spread: i128,
    /// Delta-cumulative CTA recognized in AOCI for the current period (`ending - prior`).
    pub delta_cta_credit: i128,
    /// Ending cumulative CTA in AOCI (`prior + delta`).
    pub ending_cumulative_cta_credit: i128,
}

/// Certified output of a current-rate translation run (`ASC 830-30 / IAS 21.39`, plan §12.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranslatedStatement {
    pub period: String,
    pub period_end: DateDay,
    pub functional_unit: UnitId,
    pub reporting_unit: UnitId,
    pub lines: Vec<TranslationLineResult>,
    pub total_assets_reporting: i128,
    pub total_liabilities_reporting: i128,
    pub total_contributed_equity_reporting: i128,
    pub total_revenue_reporting: i128,
    pub total_expense_reporting: i128,
    pub translated_net_income_reporting: i128,
    pub total_dividends_reporting: i128,
    pub prior_retained_earnings_reporting: i128,
    pub ending_retained_earnings_reporting: i128,
    pub cta_schedule: CtaRollForwardSchedule,
    pub certificate_digest: [u8; 32],
}

fn fx_refusal(why: impl core::fmt::Display) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        format!("fx translation/remeasurement: {why}"),
        "plan §12.4, registries/fx_laws.toml",
        "supply valid FxRateDocument evidence and balanced inputs matching the registered FX law",
    )
}

fn fx_unbalanced(why: impl core::fmt::Display) -> Refusal {
    Refusal::new(
        code::UNBALANCED,
        exit::REFUSAL,
        format!("fx translation/remeasurement: {why}"),
        "plan §12.4, FA-INV-01",
        "ensure the source trial balance and prior retained earnings balance in the source currency",
    )
}

fn fx_overflow(why: impl core::fmt::Display) -> Refusal {
    Refusal::new(
        code::LIMIT_CEILING,
        exit::REFUSAL,
        format!("fx translation/remeasurement arithmetic overflow: {why}"),
        "plan §4.4, §6.1, FA-INV-06 (every intermediate amount must fit i128)",
        "narrow the reporting scope or split activity across accounts so each exact total fits the registered amount range",
    )
}

fn fx_add(left: i128, right: i128, accumulator: &'static str) -> Result<i128, Refusal> {
    left.checked_add(right)
        .ok_or_else(|| fx_overflow(format!("{accumulator}: {left} + {right}")))
}

fn fx_sub(left: i128, right: i128, accumulator: &'static str) -> Result<i128, Refusal> {
    left.checked_sub(right)
        .ok_or_else(|| fx_overflow(format!("{accumulator}: {left} - {right}")))
}

fn fx_magnitude(value: i128, amount: &'static str) -> Result<i128, Refusal> {
    value
        .checked_abs()
        .ok_or_else(|| fx_overflow(format!("{amount}: abs({value})")))
}

fn fx_amount_error(error: AmountError) -> Refusal {
    match error {
        AmountError::Overflow => fx_overflow("converted amount exceeds the i128 range"),
        other => fx_refusal(other),
    }
}

/// Whether `doc` states `base` per whole `quote`. A rate per euro holds for
/// every precision version of the euro, so a rate recorded before a precision
/// change still converts a balance stated in the version that followed.
fn rate_between(units: &UnitRegistry, doc: &FxRateDocument, base: UnitId, quote: UnitId) -> bool {
    units.same_family(doc.base_unit, base) && units.same_family(doc.quote_unit, quote)
}

/// Execute current-rate translation (`FxLawId::TranslationCurrentRate`, `ASC 830-30 / IAS 21.39`)
/// from `functional_unit` into `reporting_unit` for `period` ending at `period_end`.
///
/// All rates come strictly from content-addressed [`FxRateDocument`]s:
/// - `closing_rate_doc` (`FxRatePurpose::PeriodClose`, `as_of == period_end`)
/// - `average_rate_doc` (`FxRatePurpose::PeriodAverage`, `as_of == period_end`)
/// - `historical_rate_docs` (`FxRatePurpose::SpotClose`, keyed by `as_of`)
///
/// Returns a [`TranslatedStatement`] with exact [`CtaRollForwardSchedule`] tie-out and
/// replayable `certificate_digest`.
#[allow(clippy::too_many_arguments)]
#[deny(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
pub fn translate_current_rate(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    period: &str,
    period_end: DateDay,
    functional_unit: UnitId,
    reporting_unit: UnitId,
    lines: &[TranslationInputLine],
    closing_rate_doc: &FxRateDocument,
    average_rate_doc: &FxRateDocument,
    historical_rate_docs: &[FxRateDocument],
    prior_retained_earnings_functional: i128,
    prior_retained_earnings_reporting: i128,
    prior_cumulative_cta_credit: i128,
    units: &UnitRegistry,
) -> Result<TranslatedStatement, Refusal> {
    if period.trim().is_empty() {
        return Err(fx_refusal("period code must not be empty"));
    }
    if functional_unit == reporting_unit {
        return Err(fx_refusal(
            "functional_unit and reporting_unit must be distinct currencies",
        ));
    }
    // An inactive member has an empty population. Its rate evidence and
    // opening carry still undergo the same validation and balance checks.
    if !rate_between(units, closing_rate_doc, reporting_unit, functional_unit)
        || closing_rate_doc.purpose != FxRatePurpose::PeriodClose
        || closing_rate_doc.as_of != period_end
    {
        return Err(fx_refusal(
            "closing_rate_doc must have base_unit == reporting_unit, quote_unit == functional_unit, purpose == PeriodClose, and as_of == period_end",
        ));
    }
    if !rate_between(units, average_rate_doc, reporting_unit, functional_unit)
        || average_rate_doc.purpose != FxRatePurpose::PeriodAverage
        || average_rate_doc.as_of != period_end
    {
        return Err(fx_refusal(
            "average_rate_doc must have base_unit == reporting_unit, quote_unit == functional_unit, purpose == PeriodAverage, and as_of == period_end",
        ));
    }

    let mut hist_by_date: BTreeMap<DateDay, (&FxRateDocument, [u8; 32])> = BTreeMap::new();
    for doc in historical_rate_docs {
        if !rate_between(units, doc, reporting_unit, functional_unit)
            || doc.purpose != FxRatePurpose::SpotClose
        {
            return Err(fx_refusal(
                "historical_rate_docs must have base_unit == reporting_unit, quote_unit == functional_unit, and purpose == SpotClose",
            ));
        }
        let commit = doc.doc_commit()?;
        if hist_by_date.insert(doc.as_of, (doc, commit)).is_some() {
            return Err(fx_refusal(format!(
                "duplicate historical SpotClose rate document for date {}",
                doc.as_of.render()
            )));
        }
    }

    let closing_commit = closing_rate_doc.doc_commit()?;
    let average_commit = average_rate_doc.doc_commit()?;
    let closing_rate = closing_rate_doc.to_rate(budget)?;
    let average_rate = average_rate_doc.to_rate(budget)?;

    let mut func_debits = 0i128;
    let mut func_credits = prior_retained_earnings_functional.max(0);
    if prior_retained_earnings_functional < 0 {
        func_debits = fx_magnitude(
            prior_retained_earnings_functional,
            "prior functional retained earnings",
        )?;
    }

    let mut out_lines = Vec::with_capacity(lines.len());
    let mut total_assets_reporting = 0i128;
    let mut total_liabilities_reporting = 0i128;
    let mut total_contributed_equity_reporting = 0i128;
    let mut total_revenue_reporting = 0i128;
    let mut total_expense_reporting = 0i128;
    let mut total_dividends_reporting = 0i128;

    // Track closing-rate equivalents of period flows for exact CTA roll-forward decomposition.
    let mut revenue_at_closing = 0i128;
    let mut expense_at_closing = 0i128;
    let mut current_equity_spread = 0i128;
    let mut dividend_spread = 0i128;

    for (idx, line) in lines.iter().enumerate() {
        if line.functional_amount.unit != functional_unit || line.functional_amount.mantissa <= 0 {
            return Err(fx_refusal(format!(
                "line {idx} functional_amount must be a positive amount in functional_unit"
            )));
        }
        match line.side {
            Side::Debit => {
                func_debits = fx_add(
                    func_debits,
                    line.functional_amount.mantissa,
                    "functional debits",
                )?;
            }
            Side::Credit => {
                func_credits = fx_add(
                    func_credits,
                    line.functional_amount.mantissa,
                    "functional credits",
                )?;
            }
        }

        let (reporting_amount, rate_doc_commit, rate_purpose) = match line.kind {
            TranslationItemKind::Asset | TranslationItemKind::Liability => {
                let amt = line
                    .functional_amount
                    .convert(
                        budget,
                        reporting_unit,
                        &closing_rate,
                        closing_rate_doc.rounding,
                        units,
                    )
                    .map_err(fx_amount_error)?;
                (amt, closing_commit, FxRatePurpose::PeriodClose)
            }
            TranslationItemKind::Revenue | TranslationItemKind::Expense => {
                let amt = line
                    .functional_amount
                    .convert(
                        budget,
                        reporting_unit,
                        &average_rate,
                        average_rate_doc.rounding,
                        units,
                    )
                    .map_err(fx_amount_error)?;
                (amt, average_commit, FxRatePurpose::PeriodAverage)
            }
            TranslationItemKind::ContributedEquity { originating_date } => {
                let Some((doc, commit)) = hist_by_date.get(&originating_date) else {
                    return Err(Refusal::new(
                        code::EVIDENCE_UNKNOWN,
                        exit::REFUSAL,
                        format!(
                            "missing historical SpotClose FxRateDocument for equity originating_date {}",
                            originating_date.render()
                        ),
                        "plan §12.4, FA-INV-05 (equity items under current-rate translation require historical SpotClose rate documents)",
                        "commit the SpotClose FxRateDocument for the equity issuance date and pass it in historical_rate_docs",
                    ));
                };
                let rate = doc.to_rate(budget)?;
                let amt = line
                    .functional_amount
                    .convert(budget, reporting_unit, &rate, doc.rounding, units)
                    .map_err(fx_amount_error)?;
                (amt, *commit, FxRatePurpose::SpotClose)
            }
            TranslationItemKind::Dividend { declaration_date } => {
                let Some((doc, commit)) = hist_by_date.get(&declaration_date) else {
                    return Err(Refusal::new(
                        code::EVIDENCE_UNKNOWN,
                        exit::REFUSAL,
                        format!(
                            "missing historical SpotClose FxRateDocument for dividend declaration_date {}",
                            declaration_date.render()
                        ),
                        "plan §12.4, FA-INV-05 (dividends under current-rate translation require SpotClose rate documents on declaration date)",
                        "commit the SpotClose FxRateDocument for the dividend declaration date and pass it in historical_rate_docs",
                    ));
                };
                let rate = doc.to_rate(budget)?;
                let amt = line
                    .functional_amount
                    .convert(budget, reporting_unit, &rate, doc.rounding, units)
                    .map_err(fx_amount_error)?;
                (amt, *commit, FxRatePurpose::SpotClose)
            }
        };
        let reporting_amount = match line.transaction_amount {
            None => reporting_amount,
            Some(fixed) => {
                if !matches!(
                    line.kind,
                    TranslationItemKind::Asset
                        | TranslationItemKind::Liability
                        | TranslationItemKind::Revenue
                        | TranslationItemKind::Expense
                ) || fixed.reporting.unit != reporting_unit
                    || fixed.reporting.mantissa <= 0
                {
                    return Err(fx_refusal(format!(
                        "line {idx} transaction amount must be a positive reporting-unit amount on an asset, liability, revenue or expense line"
                    )));
                }
                fixed.reporting
            }
        };

        let at_closing = line
            .functional_amount
            .convert(
                budget,
                reporting_unit,
                &closing_rate,
                closing_rate_doc.rounding,
                units,
            )
            .map_err(fx_amount_error)?
            .mantissa;
        let rep = reporting_amount.mantissa;

        match (line.kind, line.side) {
            (TranslationItemKind::Asset, Side::Debit) => {
                total_assets_reporting = fx_add(total_assets_reporting, rep, "reporting assets")?;
            }
            (TranslationItemKind::Asset, Side::Credit) => {
                total_assets_reporting = fx_sub(total_assets_reporting, rep, "reporting assets")?;
            }
            (TranslationItemKind::Liability, Side::Credit) => {
                total_liabilities_reporting =
                    fx_add(total_liabilities_reporting, rep, "reporting liabilities")?;
            }
            (TranslationItemKind::Liability, Side::Debit) => {
                total_liabilities_reporting =
                    fx_sub(total_liabilities_reporting, rep, "reporting liabilities")?;
            }
            (TranslationItemKind::ContributedEquity { .. }, Side::Credit) => {
                total_contributed_equity_reporting = fx_add(
                    total_contributed_equity_reporting,
                    rep,
                    "reporting contributed equity",
                )?;
                if line.is_current_period_activity {
                    let spread = fx_sub(at_closing, rep, "equity closing/historical spread")?;
                    current_equity_spread =
                        fx_add(current_equity_spread, spread, "current equity spread")?;
                }
            }
            (TranslationItemKind::ContributedEquity { .. }, Side::Debit) => {
                total_contributed_equity_reporting = fx_sub(
                    total_contributed_equity_reporting,
                    rep,
                    "reporting contributed equity",
                )?;
                if line.is_current_period_activity {
                    let spread = fx_sub(at_closing, rep, "equity closing/historical spread")?;
                    current_equity_spread =
                        fx_sub(current_equity_spread, spread, "current equity spread")?;
                }
            }
            (TranslationItemKind::Revenue, Side::Credit) => {
                total_revenue_reporting =
                    fx_add(total_revenue_reporting, rep, "reporting revenue")?;
                revenue_at_closing =
                    fx_add(revenue_at_closing, at_closing, "closing-rate revenue")?;
            }
            (TranslationItemKind::Revenue, Side::Debit) => {
                total_revenue_reporting =
                    fx_sub(total_revenue_reporting, rep, "reporting revenue")?;
                revenue_at_closing =
                    fx_sub(revenue_at_closing, at_closing, "closing-rate revenue")?;
            }
            (TranslationItemKind::Expense, Side::Debit) => {
                total_expense_reporting =
                    fx_add(total_expense_reporting, rep, "reporting expense")?;
                expense_at_closing =
                    fx_add(expense_at_closing, at_closing, "closing-rate expense")?;
            }
            (TranslationItemKind::Expense, Side::Credit) => {
                total_expense_reporting =
                    fx_sub(total_expense_reporting, rep, "reporting expense")?;
                expense_at_closing =
                    fx_sub(expense_at_closing, at_closing, "closing-rate expense")?;
            }
            (TranslationItemKind::Dividend { .. }, Side::Debit) => {
                total_dividends_reporting =
                    fx_add(total_dividends_reporting, rep, "reporting dividends")?;
                let spread = fx_sub(rep, at_closing, "dividend historical/closing spread")?;
                dividend_spread = fx_add(dividend_spread, spread, "dividend spread")?;
            }
            (TranslationItemKind::Dividend { .. }, Side::Credit) => {
                total_dividends_reporting =
                    fx_sub(total_dividends_reporting, rep, "reporting dividends")?;
                let spread = fx_sub(rep, at_closing, "dividend historical/closing spread")?;
                dividend_spread = fx_sub(dividend_spread, spread, "dividend spread")?;
            }
        }

        out_lines.push(TranslationLineResult {
            account: line.account,
            kind: line.kind,
            side: line.side,
            functional_amount: line.functional_amount,
            reporting_amount,
            rate_doc_commit,
            rate_purpose,
            transaction_evidence: line.transaction_amount.map(|fixed| fixed.evidence),
        });
    }

    if func_debits != func_credits {
        return Err(fx_unbalanced(format!(
            "functional trial balance does not balance: debits {func_debits} != credits {func_credits}"
        )));
    }

    let translated_net_income_reporting = fx_sub(
        total_revenue_reporting,
        total_expense_reporting,
        "translated net income",
    )?;
    let ending_retained_earnings_reporting = fx_sub(
        fx_add(
            prior_retained_earnings_reporting,
            translated_net_income_reporting,
            "retained earnings before dividends",
        )?,
        total_dividends_reporting,
        "ending retained earnings",
    )?;

    let net_assets_reporting = fx_sub(
        total_assets_reporting,
        total_liabilities_reporting,
        "net assets",
    )?;
    let non_cta_equity_reporting = fx_add(
        total_contributed_equity_reporting,
        ending_retained_earnings_reporting,
        "non-CTA equity",
    )?;
    let ending_cumulative_cta_credit = fx_sub(
        net_assets_reporting,
        non_cta_equity_reporting,
        "ending cumulative CTA",
    )?;
    let delta_cta_credit = fx_sub(
        ending_cumulative_cta_credit,
        prior_cumulative_cta_credit,
        "delta CTA",
    )?;

    let ni_at_closing = fx_sub(
        revenue_at_closing,
        expense_at_closing,
        "closing-rate net income",
    )?;
    let period_net_income_spread = fx_sub(
        ni_at_closing,
        translated_net_income_reporting,
        "period net income spread",
    )?;
    let equity_and_dividend_spread = fx_add(
        current_equity_spread,
        dividend_spread,
        "equity and dividend spread",
    )?;
    let opening_net_assets_retranslation = fx_sub(
        fx_sub(
            delta_cta_credit,
            period_net_income_spread,
            "opening net assets before equity/dividends",
        )?,
        equity_and_dividend_spread,
        "opening net assets retranslation",
    )?;

    let cta_schedule = CtaRollForwardSchedule {
        prior_cumulative_cta_credit,
        opening_net_assets_retranslation,
        period_net_income_spread,
        equity_and_dividend_spread,
        delta_cta_credit,
        ending_cumulative_cta_credit,
    };

    let certificate_digest = compute_translation_digest(
        period,
        period_end,
        functional_unit,
        reporting_unit,
        &closing_commit,
        &average_commit,
        &out_lines,
        prior_retained_earnings_functional,
        prior_retained_earnings_reporting,
        ending_retained_earnings_reporting,
        &cta_schedule,
    )?;

    Ok(TranslatedStatement {
        period: period.to_string(),
        period_end,
        functional_unit,
        reporting_unit,
        lines: out_lines,
        total_assets_reporting,
        total_liabilities_reporting,
        total_contributed_equity_reporting,
        total_revenue_reporting,
        total_expense_reporting,
        translated_net_income_reporting,
        total_dividends_reporting,
        prior_retained_earnings_reporting,
        ending_retained_earnings_reporting,
        cta_schedule,
        certificate_digest,
    })
}

#[allow(clippy::too_many_arguments)]
fn compute_translation_digest(
    period: &str,
    period_end: DateDay,
    functional_unit: UnitId,
    reporting_unit: UnitId,
    closing_commit: &[u8; 32],
    average_commit: &[u8; 32],
    lines: &[TranslationLineResult],
    prior_re_func: i128,
    prior_re_rep: i128,
    ending_re_rep: i128,
    cta: &CtaRollForwardSchedule,
) -> Result<[u8; 32], Refusal> {
    let mut w = Writer::new();
    w.str(period)
        .i32(period_end.0)
        .u32(functional_unit.0)
        .u32(reporting_unit.0)
        .fixed(closing_commit)
        .fixed(average_commit)
        .i128(prior_re_func)
        .i128(prior_re_rep)
        .i128(ending_re_rep)
        .i128(cta.prior_cumulative_cta_credit)
        .i128(cta.opening_net_assets_retranslation)
        .i128(cta.period_net_income_spread)
        .i128(cta.equity_and_dividend_spread)
        .i128(cta.delta_cta_credit)
        .i128(cta.ending_cumulative_cta_credit)
        .list(lines, |w, l| {
            w.u128(l.account.0)
                .u8(l.kind.tag())
                .opt(l.kind.historical_date().as_ref(), |w, d| {
                    w.i32(d.0);
                })
                .u8(match l.side {
                    Side::Debit => 0,
                    Side::Credit => 1,
                })
                .u32(l.functional_amount.unit.0)
                .i128(l.functional_amount.mantissa)
                .u32(l.reporting_amount.unit.0)
                .i128(l.reporting_amount.mantissa)
                .fixed(&l.rate_doc_commit)
                .u8(l.rate_purpose.tag());
        });
    let fixed = lines
        .iter()
        .enumerate()
        .filter_map(|(index, line)| {
            line.transaction_evidence
                .map(|evidence| u64::try_from(index).map(|index| (index, evidence)))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| fx_refusal("translation line index exceeds the certificate format"))?;
    if !fixed.is_empty() {
        w.fixed(TRANSACTION_AMOUNT_DOMAIN)
            .list(&fixed, |w, (index, evidence)| {
                w.u64(*index).fixed(evidence);
            });
    }
    let mut h = Hasher::new();
    h.update(TRANSLATION_CERTIFICATE_DOMAIN);
    h.update(&w.finish().map_err(fx_refusal)?);
    Ok(h.finalize().0)
}

/// Replay and verify a [`TranslatedStatement`] certificate byte-for-byte from its
/// inputs and [`FxRateDocument`]s (`plan §12.4`, `fa-rn6g`).
#[allow(clippy::too_many_arguments)]
pub fn verify_translation_certificate(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    claimed: &TranslatedStatement,
    lines: &[TranslationInputLine],
    closing_rate_doc: &FxRateDocument,
    average_rate_doc: &FxRateDocument,
    historical_rate_docs: &[FxRateDocument],
    prior_retained_earnings_functional: i128,
    units: &UnitRegistry,
) -> Result<(), Refusal> {
    let replayed = translate_current_rate(
        budget,
        &claimed.period,
        claimed.period_end,
        claimed.functional_unit,
        claimed.reporting_unit,
        lines,
        closing_rate_doc,
        average_rate_doc,
        historical_rate_docs,
        prior_retained_earnings_functional,
        claimed.prior_retained_earnings_reporting,
        claimed.cta_schedule.prior_cumulative_cta_credit,
        units,
    )?;
    if replayed != *claimed {
        return Err(fx_unbalanced(format!(
            "translation certificate replay mismatch on period `{}`: expected digest {:02x?}, got {:02x?}",
            claimed.period, replayed.certificate_digest, claimed.certificate_digest
        )));
    }
    Ok(())
}

/// Plan the deconsolidation CTA recycling entry (`ASC 830-30-40-1 / IAS 21.48`, plan §12.4)
/// that reclassifies accumulated `ending_cumulative_cta_credit` out of AOCI (`cta_account`)
/// into P&L (`disposal_gain_loss_account`) upon disposal/deconsolidation of the foreign operation.
#[deny(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
pub fn plan_cta_deconsolidation_recycling(
    mut template: EntryPayload,
    statement: &TranslatedStatement,
    cta_account: VId,
    disposal_gain_loss_account: VId,
    closing_rate_doc: &FxRateDocument,
    dimensions: Vec<(u32, VId)>,
    units: &UnitRegistry,
) -> Result<EntryPayload, Refusal> {
    if !template.legs.is_empty() || template.base_totals.is_some() {
        return Err(fx_refusal(
            "plan_cta_deconsolidation_recycling requires a template with empty legs and no base_totals",
        ));
    }
    if cta_account == disposal_gain_loss_account {
        return Err(fx_refusal(
            "cta_account and disposal_gain_loss_account must be distinct accounts",
        ));
    }
    if closing_rate_doc.purpose != FxRatePurpose::PeriodClose
        || closing_rate_doc.as_of != template.effective_date
        || closing_rate_doc.as_of < statement.period_end
        || !rate_between(
            units,
            closing_rate_doc,
            statement.reporting_unit,
            statement.functional_unit,
        )
    {
        return Err(fx_refusal(
            "closing_rate_doc must have purpose == PeriodClose, as_of == template.effective_date >= statement.period_end, and state statement.reporting_unit per statement.functional_unit",
        ));
    }
    if closing_rate_doc.as_of == statement.period_end {
        let closing_commit = closing_rate_doc.doc_commit()?;
        if statement.lines.iter().any(|line| {
            line.rate_purpose == FxRatePurpose::PeriodClose
                && line.rate_doc_commit != closing_commit
        }) {
            return Err(fx_refusal(
                "closing_rate_doc does not match the PeriodClose rate document committed by the translated statement",
            ));
        }
    }
    let cta_credit = statement.cta_schedule.ending_cumulative_cta_credit;
    if cta_credit == 0 {
        return Err(fx_refusal(
            "accumulated CTA is zero; no deconsolidation recycling entry is required",
        ));
    }
    let mag = fx_magnitude(cta_credit, "CTA recycling leg")?;
    let amt = Amount::new(statement.reporting_unit, mag);
    // If ending CTA is a credit (> 0), debit cta_account to zero AOCI and credit disposal_gain_loss_account.
    // If ending CTA is a debit (< 0), credit cta_account to zero AOCI and debit disposal_gain_loss_account.
    let (cta_side, pnl_side) = if cta_credit > 0 {
        (Side::Debit, Side::Credit)
    } else {
        (Side::Credit, Side::Debit)
    };

    let mut leg_cta = LegPayload::simple(cta_side, cta_account, amt);
    leg_cta.base_amount = Some(amt);
    leg_cta.dimension_set = dimensions.clone();

    let mut leg_pnl = LegPayload::simple(pnl_side, disposal_gain_loss_account, amt);
    leg_pnl.base_amount = Some(amt);
    leg_pnl.dimension_set = dimensions;

    let ev = closing_rate_doc.evidence_ref(template.book_id)?;
    if !template.evidence.contains(&ev) {
        template.evidence.push(ev);
    }
    template.evidence.sort();
    template.evidence.dedup();

    template.legs = vec![leg_cta, leg_pnl];
    template.unit_totals = EntryPayload::fold_unit_totals(&template.legs).map_err(fx_refusal)?;
    template.base_totals = Some(BaseTotals {
        unit_id: statement.reporting_unit.0,
        debits: mag,
        credits: mag,
        fx_law_oid: FxLawId::TranslationCurrentRate.oid(),
        rate_doc_oids: vec![ev.document_oid],
        residual: None,
    });
    template.validate().map_err(fx_refusal)?;
    Ok(template)
}

// =============================================================================
// FX Remeasurement (Temporal Method, ASC 830-10-45-17 / IAS 21.23; plan §12.4)
// =============================================================================

/// Temporal-method remeasurement basis (`ASC 830-10-45-17 / IAS 21.23(b)-(c)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RemeasurementBasis {
    /// Monetary assets and liabilities (cash, AR, AP, debt) remeasured at `PeriodClose`.
    MonetaryClosing,
    /// Non-monetary balance-sheet items (inventory, PP&E, intangibles, prepaid, contributed equity)
    /// remeasured at the historical `SpotClose` rate on `acquisition_date`.
    NonMonetaryHistorical { acquisition_date: DateDay },
    /// Non-monetary cost allocations in P&L (COGS, depreciation, amortization) remeasured at the
    /// historical `SpotClose` rate of the underlying asset layer on `acquisition_date`.
    HistoricalCostAllocation { acquisition_date: DateDay },
    /// Other income-statement flows (revenue, operating expenses) remeasured at `PeriodAverage`.
    FlowAverage,
}

impl RemeasurementBasis {
    const fn tag(self) -> u8 {
        match self {
            Self::MonetaryClosing => 1,
            Self::NonMonetaryHistorical { .. } => 2,
            Self::HistoricalCostAllocation { .. } => 3,
            Self::FlowAverage => 4,
        }
    }

    const fn historical_date(self) -> Option<DateDay> {
        match self {
            Self::NonMonetaryHistorical { acquisition_date }
            | Self::HistoricalCostAllocation { acquisition_date } => Some(acquisition_date),
            _ => None,
        }
    }
}

/// Input line for temporal-method remeasurement (`FxLawId::RemeasurementTemporal`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemeasurementInputLine {
    pub account: VId,
    pub account_type: AccountType,
    pub basis: RemeasurementBasis,
    pub side: Side,
    pub record_amount: Amount,
}

/// Remeasured line result under `RemeasurementTemporal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemeasurementLineResult {
    pub account: VId,
    pub account_type: AccountType,
    pub basis: RemeasurementBasis,
    pub side: Side,
    pub record_amount: Amount,
    pub functional_amount: Amount,
    pub rate_doc_commit: [u8; 32],
    pub rate_purpose: FxRatePurpose,
}

/// Certified output of a temporal-method remeasurement run (`ASC 830-10-45-17 / IAS 21.23`, plan §12.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemeasurementRunResult {
    pub period: String,
    pub period_end: DateDay,
    pub record_unit: UnitId,
    pub functional_unit: UnitId,
    pub lines: Vec<RemeasurementLineResult>,
    pub prior_cumulative_remeasurement_gain_credit: i128,
    pub cumulative_remeasurement_gain_credit: i128,
    /// Delta-cumulative remeasurement gain (> 0 credit) or loss (< 0 debit) recognized in P&L.
    pub delta_remeasurement_gain_credit: i128,
    pub pre_fx_net_income_functional: i128,
    pub remeasured_net_income_functional: i128,
    pub prior_retained_earnings_functional: i128,
    pub ending_retained_earnings_functional: i128,
    pub certificate_digest: [u8; 32],
}

/// Execute temporal-method remeasurement (`FxLawId::RemeasurementTemporal`, `ASC 830-10-45-17 / IAS 21.23`)
/// from `record_unit` (currency of record) into `functional_unit` for `period` ending at `period_end`.
///
/// Enforces temporal-method basis rules:
/// - `MonetaryClosing` is only admissible on `Asset` or `Liability` accounts.
/// - `NonMonetaryHistorical` is only admissible on `Asset`, `Liability`, or `Equity` accounts.
/// - `HistoricalCostAllocation` (COGS, depreciation, amortization) is only admissible on `Expense` accounts.
/// - `FlowAverage` is only admissible on `Revenue` or `Expense` accounts.
///
/// Recognizes the delta-cumulative remeasurement gain or loss in P&L (`delta_remeasurement_gain_credit`).
#[allow(clippy::too_many_arguments)]
#[deny(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
pub fn remeasure_temporal(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    period: &str,
    period_end: DateDay,
    record_unit: UnitId,
    functional_unit: UnitId,
    lines: &[RemeasurementInputLine],
    closing_rate_doc: &FxRateDocument,
    average_rate_doc: &FxRateDocument,
    historical_rate_docs: &[FxRateDocument],
    prior_retained_earnings_record: i128,
    prior_retained_earnings_functional: i128,
    prior_cumulative_remeasurement_gain_credit: i128,
    units: &UnitRegistry,
) -> Result<RemeasurementRunResult, Refusal> {
    if period.trim().is_empty() {
        return Err(fx_refusal("period code must not be empty"));
    }
    if record_unit == functional_unit {
        return Err(fx_refusal(
            "record_unit and functional_unit must be distinct currencies",
        ));
    }
    if lines.is_empty() {
        return Err(fx_refusal("remeasurement input lines must not be empty"));
    }
    if !rate_between(units, closing_rate_doc, functional_unit, record_unit)
        || closing_rate_doc.purpose != FxRatePurpose::PeriodClose
        || closing_rate_doc.as_of != period_end
    {
        return Err(fx_refusal(
            "closing_rate_doc must have base_unit == functional_unit, quote_unit == record_unit, purpose == PeriodClose, and as_of == period_end",
        ));
    }
    if !rate_between(units, average_rate_doc, functional_unit, record_unit)
        || average_rate_doc.purpose != FxRatePurpose::PeriodAverage
        || average_rate_doc.as_of != period_end
    {
        return Err(fx_refusal(
            "average_rate_doc must have base_unit == functional_unit, quote_unit == record_unit, purpose == PeriodAverage, and as_of == period_end",
        ));
    }

    let mut hist_by_date: BTreeMap<DateDay, (&FxRateDocument, [u8; 32])> = BTreeMap::new();
    for doc in historical_rate_docs {
        if !rate_between(units, doc, functional_unit, record_unit)
            || doc.purpose != FxRatePurpose::SpotClose
        {
            return Err(fx_refusal(
                "historical_rate_docs must have base_unit == functional_unit, quote_unit == record_unit, and purpose == SpotClose",
            ));
        }
        let commit = doc.doc_commit()?;
        if hist_by_date.insert(doc.as_of, (doc, commit)).is_some() {
            return Err(fx_refusal(format!(
                "duplicate historical SpotClose rate document for date {}",
                doc.as_of.render()
            )));
        }
    }

    let closing_commit = closing_rate_doc.doc_commit()?;
    let average_commit = average_rate_doc.doc_commit()?;
    let closing_rate = closing_rate_doc.to_rate(budget)?;
    let average_rate = average_rate_doc.to_rate(budget)?;

    let mut rec_debits = 0i128;
    let mut rec_credits = prior_retained_earnings_record.max(0);
    if prior_retained_earnings_record < 0 {
        rec_debits = fx_magnitude(
            prior_retained_earnings_record,
            "prior record retained earnings",
        )?;
    }

    let mut out_lines = Vec::with_capacity(lines.len());
    let mut bs_dr_minus_cr = 0i128;
    let mut pre_fx_pnl_cr_minus_dr = 0i128;

    for (idx, line) in lines.iter().enumerate() {
        if line.record_amount.unit != record_unit || line.record_amount.mantissa <= 0 {
            return Err(fx_refusal(format!(
                "line {idx} record_amount must be a positive amount in record_unit"
            )));
        }

        // Validate basis admissibility against account_type per ASC 830-10-45-17 / IAS 21.23.
        let basis_ok = matches!(
            (line.account_type, line.basis),
            (
                AccountType::ASSET | AccountType::LIABILITY,
                RemeasurementBasis::MonetaryClosing
                    | RemeasurementBasis::NonMonetaryHistorical { .. },
            ) | (
                AccountType::EQUITY,
                RemeasurementBasis::NonMonetaryHistorical { .. }
            ) | (AccountType::REVENUE, RemeasurementBasis::FlowAverage)
                | (
                    AccountType::EXPENSE,
                    RemeasurementBasis::FlowAverage
                        | RemeasurementBasis::HistoricalCostAllocation { .. },
                )
        );
        if !basis_ok {
            return Err(fx_refusal(format!(
                "line {idx} account_type {:?} is not admissible with temporal remeasurement basis {:?}",
                line.account_type, line.basis
            )));
        }

        match line.side {
            Side::Debit => {
                rec_debits = fx_add(rec_debits, line.record_amount.mantissa, "record debits")?;
            }
            Side::Credit => {
                rec_credits = fx_add(rec_credits, line.record_amount.mantissa, "record credits")?;
            }
        }

        let (functional_amount, rate_doc_commit, rate_purpose) = match line.basis {
            RemeasurementBasis::MonetaryClosing => {
                let amt = line
                    .record_amount
                    .convert(
                        budget,
                        functional_unit,
                        &closing_rate,
                        closing_rate_doc.rounding,
                        units,
                    )
                    .map_err(fx_amount_error)?;
                (amt, closing_commit, FxRatePurpose::PeriodClose)
            }
            RemeasurementBasis::FlowAverage => {
                let amt = line
                    .record_amount
                    .convert(
                        budget,
                        functional_unit,
                        &average_rate,
                        average_rate_doc.rounding,
                        units,
                    )
                    .map_err(fx_amount_error)?;
                (amt, average_commit, FxRatePurpose::PeriodAverage)
            }
            RemeasurementBasis::NonMonetaryHistorical { acquisition_date }
            | RemeasurementBasis::HistoricalCostAllocation { acquisition_date } => {
                let Some((doc, commit)) = hist_by_date.get(&acquisition_date) else {
                    return Err(Refusal::new(
                        code::EVIDENCE_UNKNOWN,
                        exit::REFUSAL,
                        format!(
                            "missing historical SpotClose FxRateDocument for non-monetary acquisition_date {}",
                            acquisition_date.render()
                        ),
                        "plan §12.4, FA-INV-05 (non-monetary items and historical cost allocations under temporal remeasurement require historical SpotClose rate documents)",
                        "commit the SpotClose FxRateDocument for the acquisition date and pass it in historical_rate_docs",
                    ));
                };
                let rate = doc.to_rate(budget)?;
                let amt = line
                    .record_amount
                    .convert(budget, functional_unit, &rate, doc.rounding, units)
                    .map_err(fx_amount_error)?;
                (amt, *commit, FxRatePurpose::SpotClose)
            }
        };

        let func = functional_amount.mantissa;
        match line.account_type {
            AccountType::REVENUE | AccountType::EXPENSE => match line.side {
                Side::Credit => {
                    pre_fx_pnl_cr_minus_dr = fx_add(pre_fx_pnl_cr_minus_dr, func, "pre-FX income")?
                }
                Side::Debit => {
                    pre_fx_pnl_cr_minus_dr = fx_sub(pre_fx_pnl_cr_minus_dr, func, "pre-FX income")?
                }
            },
            AccountType::ASSET | AccountType::LIABILITY | AccountType::EQUITY => match line.side {
                Side::Debit => {
                    bs_dr_minus_cr = fx_add(bs_dr_minus_cr, func, "remeasured balance sheet")?
                }
                Side::Credit => {
                    bs_dr_minus_cr = fx_sub(bs_dr_minus_cr, func, "remeasured balance sheet")?
                }
            },
            _ => {
                return Err(fx_refusal(
                    "statistical/memo accounts cannot participate in temporal remeasurement",
                ));
            }
        }

        out_lines.push(RemeasurementLineResult {
            account: line.account,
            account_type: line.account_type,
            basis: line.basis,
            side: line.side,
            record_amount: line.record_amount,
            functional_amount,
            rate_doc_commit,
            rate_purpose,
        });
    }

    if rec_debits != rec_credits {
        return Err(fx_unbalanced(format!(
            "record-currency trial balance does not balance: debits {rec_debits} != credits {rec_credits}"
        )));
    }

    let pre_fx_equity_carry = fx_add(
        prior_retained_earnings_functional,
        pre_fx_pnl_cr_minus_dr,
        "pre-FX equity carry",
    )?;
    let delta_remeasurement_gain_credit = fx_sub(
        bs_dr_minus_cr,
        pre_fx_equity_carry,
        "delta remeasurement gain",
    )?;
    let cumulative_remeasurement_gain_credit = fx_add(
        prior_cumulative_remeasurement_gain_credit,
        delta_remeasurement_gain_credit,
        "cumulative remeasurement gain",
    )?;
    let remeasured_net_income_functional = fx_add(
        pre_fx_pnl_cr_minus_dr,
        delta_remeasurement_gain_credit,
        "remeasured net income",
    )?;
    let ending_retained_earnings_functional = fx_add(
        prior_retained_earnings_functional,
        remeasured_net_income_functional,
        "ending retained earnings",
    )?;

    let certificate_digest = compute_remeasurement_digest(
        period,
        period_end,
        record_unit,
        functional_unit,
        &closing_commit,
        &average_commit,
        &out_lines,
        prior_retained_earnings_record,
        prior_retained_earnings_functional,
        ending_retained_earnings_functional,
        prior_cumulative_remeasurement_gain_credit,
        cumulative_remeasurement_gain_credit,
        delta_remeasurement_gain_credit,
        pre_fx_pnl_cr_minus_dr,
        remeasured_net_income_functional,
    )?;

    Ok(RemeasurementRunResult {
        period: period.to_string(),
        period_end,
        record_unit,
        functional_unit,
        lines: out_lines,
        prior_cumulative_remeasurement_gain_credit,
        cumulative_remeasurement_gain_credit,
        delta_remeasurement_gain_credit,
        pre_fx_net_income_functional: pre_fx_pnl_cr_minus_dr,
        remeasured_net_income_functional,
        prior_retained_earnings_functional,
        ending_retained_earnings_functional,
        certificate_digest,
    })
}

#[allow(clippy::too_many_arguments)]
fn compute_remeasurement_digest(
    period: &str,
    period_end: DateDay,
    record_unit: UnitId,
    functional_unit: UnitId,
    closing_commit: &[u8; 32],
    average_commit: &[u8; 32],
    lines: &[RemeasurementLineResult],
    prior_re_rec: i128,
    prior_re_func: i128,
    ending_re_func: i128,
    prior_cum_gain: i128,
    cum_gain: i128,
    delta_gain: i128,
    pre_fx_ni: i128,
    remeasured_ni: i128,
) -> Result<[u8; 32], Refusal> {
    let mut w = Writer::new();
    w.str(period)
        .i32(period_end.0)
        .u32(record_unit.0)
        .u32(functional_unit.0)
        .fixed(closing_commit)
        .fixed(average_commit)
        .i128(prior_re_rec)
        .i128(prior_re_func)
        .i128(ending_re_func)
        .i128(prior_cum_gain)
        .i128(cum_gain)
        .i128(delta_gain)
        .i128(pre_fx_ni)
        .i128(remeasured_ni)
        .list(lines, |w, l| {
            w.u128(l.account.0)
                .u8(l.account_type.0)
                .u8(l.basis.tag())
                .opt(l.basis.historical_date().as_ref(), |w, d| {
                    w.i32(d.0);
                })
                .u8(match l.side {
                    Side::Debit => 0,
                    Side::Credit => 1,
                })
                .u32(l.record_amount.unit.0)
                .i128(l.record_amount.mantissa)
                .u32(l.functional_amount.unit.0)
                .i128(l.functional_amount.mantissa)
                .fixed(&l.rate_doc_commit)
                .u8(l.rate_purpose.tag());
        });
    let mut h = Hasher::new();
    h.update(REMEASUREMENT_CERTIFICATE_DOMAIN);
    h.update(&w.finish().map_err(fx_refusal)?);
    Ok(h.finalize().0)
}

/// Replay and verify a [`RemeasurementRunResult`] certificate byte-for-byte from its
/// inputs and [`FxRateDocument`]s (`plan §12.4`, `fa-rn6g`).
#[allow(clippy::too_many_arguments)]
pub fn verify_remeasurement_certificate(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    claimed: &RemeasurementRunResult,
    lines: &[RemeasurementInputLine],
    closing_rate_doc: &FxRateDocument,
    average_rate_doc: &FxRateDocument,
    historical_rate_docs: &[FxRateDocument],
    prior_retained_earnings_record: i128,
    units: &UnitRegistry,
) -> Result<(), Refusal> {
    let replayed = remeasure_temporal(
        budget,
        &claimed.period,
        claimed.period_end,
        claimed.record_unit,
        claimed.functional_unit,
        lines,
        closing_rate_doc,
        average_rate_doc,
        historical_rate_docs,
        prior_retained_earnings_record,
        claimed.prior_retained_earnings_functional,
        claimed.prior_cumulative_remeasurement_gain_credit,
        units,
    )?;
    if replayed != *claimed {
        return Err(fx_unbalanced(format!(
            "remeasurement certificate replay mismatch on period `{}`: expected digest {:02x?}, got {:02x?}",
            claimed.period, replayed.certificate_digest, claimed.certificate_digest
        )));
    }
    Ok(())
}

/// Plan the delta-cumulative temporal remeasurement entry (`FxLawId::RemeasurementTemporal`, plan §12.4)
/// that posts `delta_remeasurement_gain_credit` between `remeasurement_adjustment_account` (balance sheet)
/// and `remeasurement_gain_loss_account` (P&L), citing the period's `closing_rate_doc`, `average_rate_doc`,
/// and `historical_rate_docs`.
#[allow(clippy::too_many_arguments)]
#[deny(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
pub fn plan_remeasurement_entry(
    mut template: EntryPayload,
    run: &RemeasurementRunResult,
    remeasurement_adjustment_account: VId,
    remeasurement_gain_loss_account: VId,
    closing_rate_doc: &FxRateDocument,
    average_rate_doc: &FxRateDocument,
    historical_rate_docs: &[FxRateDocument],
    dimensions: Vec<(u32, VId)>,
    units: &UnitRegistry,
) -> Result<EntryPayload, Refusal> {
    if !template.legs.is_empty() || template.base_totals.is_some() {
        return Err(fx_refusal(
            "plan_remeasurement_entry requires a template with empty legs and no base_totals",
        ));
    }
    if remeasurement_adjustment_account == remeasurement_gain_loss_account {
        return Err(fx_refusal(
            "remeasurement_adjustment_account and remeasurement_gain_loss_account must be distinct accounts",
        ));
    }
    if closing_rate_doc.purpose != FxRatePurpose::PeriodClose
        || closing_rate_doc.as_of != template.effective_date
        || closing_rate_doc.as_of != run.period_end
        || !rate_between(
            units,
            closing_rate_doc,
            run.functional_unit,
            run.record_unit,
        )
    {
        return Err(fx_refusal(
            "closing_rate_doc must have purpose == PeriodClose, as_of == template.effective_date == run.period_end, base_unit == run.functional_unit, and quote_unit == run.record_unit",
        ));
    }
    if average_rate_doc.purpose != FxRatePurpose::PeriodAverage
        || average_rate_doc.as_of != run.period_end
        || !rate_between(
            units,
            average_rate_doc,
            run.functional_unit,
            run.record_unit,
        )
    {
        return Err(fx_refusal(
            "average_rate_doc must have purpose == PeriodAverage, as_of == run.period_end, base_unit == run.functional_unit, and quote_unit == run.record_unit",
        ));
    }
    let closing_commit = closing_rate_doc.doc_commit()?;
    let average_commit = average_rate_doc.doc_commit()?;
    let mut hist_commits: BTreeMap<DateDay, [u8; 32]> = BTreeMap::new();
    for doc in historical_rate_docs {
        if doc.purpose != FxRatePurpose::SpotClose
            || !rate_between(units, doc, run.functional_unit, run.record_unit)
        {
            return Err(fx_refusal(
                "historical_rate_docs must have purpose == SpotClose, base_unit == run.functional_unit, and quote_unit == run.record_unit",
            ));
        }
        let commit = doc.doc_commit()?;
        if hist_commits.insert(doc.as_of, commit).is_some() {
            return Err(fx_refusal(format!(
                "duplicate historical SpotClose rate document for date {}",
                doc.as_of.render()
            )));
        }
    }
    for line in &run.lines {
        let matches_doc = match line.rate_purpose {
            FxRatePurpose::PeriodClose => line.rate_doc_commit == closing_commit,
            FxRatePurpose::PeriodAverage => line.rate_doc_commit == average_commit,
            FxRatePurpose::SpotClose => line
                .basis
                .historical_date()
                .and_then(|d| hist_commits.get(&d))
                .is_some_and(|commit| *commit == line.rate_doc_commit),
            FxRatePurpose::Settlement => false,
        };
        if !matches_doc {
            return Err(fx_refusal(
                "supplied rate documents do not match the rate document commits bound by the remeasurement run",
            ));
        }
    }
    let delta = run.delta_remeasurement_gain_credit;
    if delta == 0 {
        return Err(fx_refusal(
            "delta_remeasurement_gain_credit is zero; no remeasurement entry is required",
        ));
    }
    let mag = fx_magnitude(delta, "remeasurement gain/loss leg")?;
    let amt = Amount::new(run.functional_unit, mag);
    let (adj_side, pnl_side) = if delta > 0 {
        (Side::Debit, Side::Credit)
    } else {
        (Side::Credit, Side::Debit)
    };

    let mut leg_adj = LegPayload::simple(adj_side, remeasurement_adjustment_account, amt);
    leg_adj.base_amount = Some(amt);
    leg_adj.dimension_set = dimensions.clone();

    let mut leg_pnl = LegPayload::simple(pnl_side, remeasurement_gain_loss_account, amt);
    leg_pnl.base_amount = Some(amt);
    leg_pnl.dimension_set = dimensions;

    let mut rate_doc_oids = Vec::new();
    for doc in std::iter::once(closing_rate_doc)
        .chain(std::iter::once(average_rate_doc))
        .chain(historical_rate_docs.iter())
    {
        let ev = doc.evidence_ref(template.book_id)?;
        rate_doc_oids.push(ev.document_oid);
        if !template.evidence.contains(&ev) {
            template.evidence.push(ev);
        }
    }
    template.evidence.sort();
    template.evidence.dedup();
    rate_doc_oids.sort();
    rate_doc_oids.dedup();

    template.legs = vec![leg_adj, leg_pnl];
    template.unit_totals = EntryPayload::fold_unit_totals(&template.legs).map_err(fx_refusal)?;
    template.base_totals = Some(BaseTotals {
        unit_id: run.functional_unit.0,
        debits: mag,
        credits: mag,
        fx_law_oid: FxLawId::RemeasurementTemporal.oid(),
        rate_doc_oids,
        residual: None,
    });
    template.validate().map_err(fx_refusal)?;
    Ok(template)
}

#[cfg(test)]
#[test]
fn cross_currency_settlement_matches_plan_example() {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_journal::evidence::{Document, add_document};
    use fa_journal::genesis::{
        AccountSpec, BookContext, BookSpec, TimeZonePolicy, UnitPolicy, create_book,
        create_periods, install_chart,
    };
    use fa_journal::{
        Capability, FxLawId, FxRateDocument, FxRatePurpose, FxRateTerms, PostRequest,
        plan_realized_fx_settlement, post, transition_period, value_proposal,
    };
    use fa_model::{
        AccountType, EntryClass, EntryOrigin, EntryPayload, Erasable, Id128, LegPayload, Oid,
        SealKey, Settlement, Supersession, SupersessionKind, SymbolTable, account_vid,
    };
    use fa_money::{Amount, ArithmeticBudget, BudgetLimits, RoundingLaw, Side, UnitRegistry};
    use fa_reference::fx::{OracleRealizedLeg, verify_realized_fx};
    use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
    use fgdb::{Database, DatabaseKeys};
    use fgdb_types::VId;
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    const PRINCIPAL: VId = VId(7);
    const PERIOD: &str = "FY2026-P03";

    let runtime = RuntimeBuilder::new().build().expect("runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [0x51; 32],
        DatabaseSecurityNamespaceId([0x52; 32]),
        [0x53; 32],
    );
    let mut db = runtime
        .block_on(Database::open_memory(&ctx.commit(), keys))
        .expect("open_memory");
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").expect("USD");
    let eur = units.lookup("EUR").expect("EUR");
    let calendar = FiscalCalendar::monthly("cal", 1, 1).expect("calendar");
    let book_id = Id128([0x54; 16]);
    let spec = BookSpec {
        book_id,
        name: "Plan 5.2 FX Co".into(),
        base_unit: usd,
        calendar: calendar.clone(),
        time_zone_policy: Some(TimeZonePolicy::Utc),
        entities: Vec::new(),
        opening_date: None,
    };
    let symbols = SymbolTable::compiled();
    runtime
        .block_on(create_book(&mut db, &ctx, &spec, &units, &symbols))
        .expect("create_book");
    let book = BookContext {
        book_id,
        calendar,
        units,
        seal_key: SealKey([0x55; 32]),
        symbols,
    };
    let jan1 = DateDay::from_ymd(2026, 1, 1).expect("jan1");
    let mar10 = DateDay::from_ymd(2026, 3, 10).expect("mar10");
    let mar25 = DateDay::from_ymd(2026, 3, 25).expect("mar25");
    let chart = vec![
        AccountSpec {
            code: "1000".into(),
            name: "Cash USD".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "1200".into(),
            name: "Accounts Receivable".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "3900".into(),
            name: "FX Conversion".into(),
            account_type: AccountType::EQUITY.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "4000".into(),
            name: "Revenue".into(),
            account_type: AccountType::REVENUE.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "7100".into(),
            name: "Realized FX Gain/Loss".into(),
            account_type: AccountType::REVENUE.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
    ];
    let cap_schema = Capability::embedded(PRINCIPAL, &["schema_change"]).expect("schema cap");
    let cap_post = Capability::embedded(PRINCIPAL, &["read", "post"]).expect("post cap");
    let cap_close = Capability::embedded(PRINCIPAL, &["close"]).expect("close cap");
    runtime
        .block_on(install_chart(
            &mut db,
            &ctx,
            &book,
            &chart,
            PRINCIPAL,
            jan1,
            b"plan52-chart",
            Erasable::seal(&"chart".to_string(), None, &book.seal_key, [1; 32], [1; 24]),
            &cap_schema,
        ))
        .expect("install_chart")
        .expect("admitted");
    runtime
        .block_on(create_periods(
            &mut db,
            &ctx,
            &book,
            2026,
            PRINCIPAL,
            Erasable::seal(
                &"periods".to_string(),
                None,
                &book.seal_key,
                [2; 32],
                [2; 24],
            ),
            &cap_schema,
        ))
        .expect("create_periods")
        .expect("admitted");
    runtime
        .block_on(transition_period(
            &mut db,
            &ctx,
            &book,
            PERIOD,
            PeriodTransition::Open,
            PRINCIPAL,
            1,
            b"open-p03",
            Erasable::seal(&"open".to_string(), None, &book.seal_key, [3; 32], [3; 24]),
            &cap_close,
            &[],
        ))
        .expect("open period")
        .expect("admitted");
    let voucher = Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: b"plan-5.2-invoice-and-receipt".to_vec(),
    };
    runtime
        .block_on(add_document(&mut db, &ctx, &book, &voucher))
        .expect("add voucher")
        .expect("admitted");
    let voucher_ref = voucher.evidence_ref(1);

    let cash = account_vid(book_id, "1000");
    let ar = account_vid(book_id, "1200");
    let conv = account_vid(book_id, "3900");
    let rev = account_vid(book_id, "4000");
    let fx_gain = account_vid(book_id, "7100");

    // 1. Plan §5.2 invoice: EUR 1,000.00 valued at 1.05 USD/EUR -> USD 1,050.00 carrying basis.
    let rate_inv = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 105,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        mar10,
        1_700_100_000_000_000_000,
        FxRatePurpose::SpotClose,
        "ECB",
    )
    .expect("rate_inv");
    let rate_inv_doc = rate_inv
        .document(book_id, PRINCIPAL, 3)
        .expect("inv rate doc");
    runtime
        .block_on(add_document(&mut db, &ctx, &book, &rate_inv_doc))
        .expect("add inv rate")
        .expect("admitted");

    let mut budget = ArithmeticBudget::new(&root, BudgetLimits::uniform(1_000_000, 0), 4096);
    let make_template =
        |day: DateDay, legs: Vec<LegPayload>, key: &[u8], class: EntryClass| EntryPayload {
            schema_minor: 0,
            book_id,
            branch_id: Id128::TRUNK,
            class,
            effective_date: day,
            document_date: Some(day),
            description: Erasable::seal(
                &String::from_utf8_lossy(key).into_owned(),
                None,
                &book.seal_key,
                [9; 32],
                [9; 24],
            ),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap_or_default(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([8; 32]),
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: vec![voucher_ref],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };

    let inv_prop = value_proposal(
        &mut budget,
        make_template(
            mar10,
            vec![
                LegPayload::simple(Side::Debit, ar, Amount::new(eur, 100_000)),
                LegPayload::simple(Side::Credit, rev, Amount::new(eur, 100_000)),
            ],
            b"plan52-eur-invoice",
            EntryClass::ORIGINAL,
        ),
        &spec,
        &book.units,
        FxLawId::SpotClose,
        std::slice::from_ref(&rate_inv),
    )
    .expect("value invoice");
    assert_eq!(
        inv_prop.legs[0].base_amount,
        Some(Amount::new(usd, 105_000))
    );
    let inv_posted = runtime
        .block_on(post(
            &mut db,
            &ctx,
            &book,
            PostRequest {
                proposal: inv_prop,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: cap_post.clone(),
            },
        ))
        .expect("post inv")
        .expect("inv admitted");
    let inv_ref = inv_posted.entry_ref();

    // 2. Plan §5.2 six-leg settlement: USD 1,100.00 receipt at 1.10 USD/EUR settles EUR 1,000.00 AR
    //    carrying USD 1,050.00 -> Realized FX Gain USD 50.00 via Conversion account.
    let rate_settle = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 110,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        mar25,
        1_700_200_000_000_000_000,
        FxRatePurpose::Settlement,
        "ECB",
    )
    .expect("rate_settle");
    let rate_settle_doc = rate_settle
        .document(book_id, PRINCIPAL, 3)
        .expect("settle rate doc");
    runtime
        .block_on(add_document(&mut db, &ctx, &book, &rate_settle_doc))
        .expect("add settle rate")
        .expect("admitted");

    let mut settle_prop = plan_realized_fx_settlement(
        &mut budget,
        make_template(
            mar25,
            Vec::new(),
            b"plan52-usd-receipt",
            EntryClass::ORIGINAL,
        ),
        ar,
        Side::Credit,
        Amount::new(eur, 100_000),
        Amount::new(usd, 105_000),
        cash,
        conv,
        fx_gain,
        &rate_settle,
        Vec::new(),
        &book.units,
    )
    .expect("plan six-leg realized FX settlement");
    settle_prop.legs[0].settles = vec![Settlement {
        target: inv_ref,
        ordinal: 0,
        amount: Amount::new(eur, 100_000),
    }];

    // Verify exact six-leg shape from plan §5.2:
    // Cr AR EUR 1,000 (USD 1,050), Dr Conv EUR 1,000 (USD 1,050),
    // Dr Cash USD 1,100, Cr Conv USD 1,100, Dr Conv USD 50, Cr RealizedFxGain USD 50.
    assert_eq!(settle_prop.legs.len(), 6);
    let leg_tuples: Vec<(Side, VId, u32, i128, i128)> = settle_prop
        .legs
        .iter()
        .map(|l| {
            (
                l.side,
                l.account_ref,
                l.amount.unit.0,
                l.amount.mantissa,
                l.base_amount.expect("base_amount").mantissa,
            )
        })
        .collect();
    for expected in [
        (Side::Credit, ar, eur.0, 100_000, 105_000),
        (Side::Debit, conv, eur.0, 100_000, 105_000),
        (Side::Debit, cash, usd.0, 110_000, 110_000),
        (Side::Credit, conv, usd.0, 110_000, 110_000),
        (Side::Debit, conv, usd.0, 5_000, 5_000),
        (Side::Credit, fx_gain, usd.0, 5_000, 5_000),
    ] {
        assert!(
            leg_tuples.contains(&expected),
            "missing plan §5.2 leg {expected:?} in {leg_tuples:?}"
        );
    }

    // Independent reference oracle verification (`FA-INV-01.realized-fx`).
    let oracle_legs: Vec<OracleRealizedLeg> = settle_prop
        .legs
        .iter()
        .map(|l| OracleRealizedLeg {
            side: match l.side {
                Side::Debit => fa_reference::Side::Debit,
                Side::Credit => fa_reference::Side::Credit,
            },
            account: l.account_ref.0,
            unit: l.amount.unit.0,
            mantissa: l.amount.mantissa,
            base_unit: l.base_amount.expect("base").unit.0,
            base_mantissa: l.base_amount.expect("base").mantissa,
            entity: None,
        })
        .collect();
    verify_realized_fx(&oracle_legs, usd.0, 2, eur.0, 2, 110, 100, "HalfEven")
        .expect("reference oracle verifies plan §5.2 six-leg settlement");

    // Planted negative: a supplied base_amount disagreeing with the journal-derived carrying basis
    // (105,001 instead of 105,000) is refused at commit.
    let mut forged = plan_realized_fx_settlement(
        &mut budget,
        make_template(
            mar25,
            Vec::new(),
            b"plan52-forged-basis",
            EntryClass::ORIGINAL,
        ),
        ar,
        Side::Credit,
        Amount::new(eur, 100_000),
        Amount::new(usd, 105_001),
        cash,
        conv,
        fx_gain,
        &rate_settle,
        Vec::new(),
        &book.units,
    )
    .expect("plan forged");
    forged.legs[0].settles = vec![Settlement {
        target: inv_ref,
        ordinal: 0,
        amount: Amount::new(eur, 100_000),
    }];
    let refused = runtime
        .block_on(post(
            &mut db,
            &ctx,
            &book,
            PostRequest {
                proposal: forged,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: cap_post.clone(),
            },
        ))
        .expect("forged post transport");
    assert!(
        refused.is_err(),
        "forged carrying basis disagreeing with open item must be refused"
    );

    // Commit the exact six-leg settlement and verify functional balances.
    let settle_posted = runtime
        .block_on(post(
            &mut db,
            &ctx,
            &book,
            PostRequest {
                proposal: settle_prop.clone(),
                approvals: Vec::new(),
                plan_certificate: None,
                capability: cap_post.clone(),
            },
        ))
        .expect("post settle")
        .expect("settle admitted");
    let settle_ref = settle_posted.entry_ref();

    let f_fold = fold_period_functional(&db, &book, PERIOD, None).expect("functional fold");
    verify_functional_fold(&db, &book, PERIOD, &f_fold).expect("verify functional fold");
    assert_eq!(
        f_fold.total_debits().expect("debits"),
        f_fold.total_credits().expect("credits")
    );
    let cell_net = |acct: VId| {
        f_fold
            .cell(&FunctionalCellKey {
                account: acct,
                unit_id: usd.0,
                period: PERIOD.into(),
                entity: None,
            })
            .and_then(FunctionalCell::net)
            .unwrap_or(0)
    };
    assert_eq!(
        cell_net(conv),
        0,
        "conversion account functional balance must be zero"
    );
    assert_eq!(cell_net(cash), 110_000);
    assert_eq!(cell_net(ar), 0);
    assert_eq!(cell_net(rev), -105_000);
    assert_eq!(cell_net(fx_gain), -5_000);

    // 3. Reversing the settlement restores the open EUR 1,000 / USD 1,050 AR item and zeroes gain.
    let mut rev_legs = settle_prop.legs.clone();
    for leg in &mut rev_legs {
        leg.side = leg.side.flipped();
        leg.settles.clear();
    }
    let mut rev_prop = make_template(
        mar25,
        rev_legs,
        b"plan52-reverse-receipt",
        EntryClass::REVERSAL,
    );
    rev_prop.base_totals = settle_prop.base_totals.clone();
    // A reversal keeps the original valuation and the Rate document it cites.
    rev_prop.evidence = settle_prop.evidence.clone();
    rev_prop.supersession = vec![Supersession {
        kind: SupersessionKind::Reverses,
        target: settle_ref,
        reason_code: 1,
    }];
    runtime
        .block_on(post(
            &mut db,
            &ctx,
            &book,
            PostRequest {
                proposal: rev_prop,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: cap_post,
            },
        ))
        .expect("post reversal")
        .expect("reversal admitted");

    let after_rev = fold_period_functional(&db, &book, PERIOD, None).expect("fold after reversal");
    let rev_net = |acct: VId| {
        after_rev
            .cell(&FunctionalCellKey {
                account: acct,
                unit_id: usd.0,
                period: PERIOD.into(),
                entity: None,
            })
            .and_then(FunctionalCell::net)
            .unwrap_or(0)
    };
    assert_eq!(rev_net(ar), 105_000, "AR carrying basis restored exactly");
    assert_eq!(rev_net(cash), 0);
    assert_eq!(rev_net(conv), 0);
    assert_eq!(rev_net(fx_gain), 0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_journal::FxRateTerms;
    use fa_model::{EntryOrigin, Erasable, Id128, Oid, SealKey, SupersessionKind};
    use fa_money::{BudgetLimits, RoundingLaw};

    struct FxFixture {
        units: UnitRegistry,
        source: UnitId,
        target: UnitId,
        date: DateDay,
        close: FxRateDocument,
        average: FxRateDocument,
    }

    impl FxFixture {
        fn new(rate_num: u128) -> Self {
            let units = UnitRegistry::with_defaults();
            let source = units.lookup("EUR").unwrap();
            let target = units.lookup("USD").unwrap();
            let date = DateDay::from_ymd(2026, 1, 31).unwrap();
            let rate_doc = |purpose| {
                FxRateDocument::new(
                    FxRateTerms {
                        base_unit: target,
                        quote_unit: source,
                        rate_num,
                        rate_den: 1,
                        rounding: RoundingLaw::HalfEven,
                    },
                    date,
                    1,
                    purpose,
                    "exact boundary fixture",
                )
                .unwrap()
            };
            Self {
                units,
                source,
                target,
                date,
                close: rate_doc(FxRatePurpose::PeriodClose),
                average: rate_doc(FxRatePurpose::PeriodAverage),
            }
        }

        fn lines(&self, amount: i128) -> Vec<TranslationInputLine> {
            [
                (TranslationItemKind::Asset, Side::Debit),
                (TranslationItemKind::Asset, Side::Debit),
                (TranslationItemKind::Liability, Side::Credit),
                (TranslationItemKind::Liability, Side::Credit),
            ]
            .into_iter()
            .map(|(kind, side)| TranslationInputLine {
                account: VId(1),
                kind,
                side,
                functional_amount: Amount::new(self.source, amount),
                is_current_period_activity: true,
                transaction_amount: None,
            })
            .collect()
        }

        fn translate(
            &self,
            lines: &[TranslationInputLine],
            prior_functional: i128,
        ) -> Result<TranslatedStatement, Refusal> {
            let cx = asupersync::Cx::detached_cancel_context();
            let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(1_000_000, 0), 4096);
            translate_current_rate(
                &mut budget,
                "2026-01",
                self.date,
                self.source,
                self.target,
                lines,
                &self.close,
                &self.average,
                &[],
                prior_functional,
                0,
                0,
                &self.units,
            )
        }

        fn remeasure(
            &self,
            lines: &[RemeasurementInputLine],
            prior_record: i128,
        ) -> Result<RemeasurementRunResult, Refusal> {
            let cx = asupersync::Cx::detached_cancel_context();
            let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(1_000_000, 0), 4096);
            remeasure_temporal(
                &mut budget,
                "2026-01",
                self.date,
                self.source,
                self.target,
                lines,
                &self.close,
                &self.average,
                &[],
                prior_record,
                0,
                0,
                &self.units,
            )
        }

        fn remeasurement_lines(&self, amount: i128) -> Vec<RemeasurementInputLine> {
            self.lines(amount)
                .into_iter()
                .map(|line| RemeasurementInputLine {
                    account: line.account,
                    account_type: if line.side == Side::Debit {
                        AccountType::ASSET
                    } else {
                        AccountType::LIABILITY
                    },
                    basis: RemeasurementBasis::MonetaryClosing,
                    side: line.side,
                    record_amount: line.functional_amount,
                })
                .collect()
        }

        fn template(&self) -> EntryPayload {
            EntryPayload {
                schema_minor: 0,
                book_id: Id128([1; 16]),
                branch_id: Id128::TRUNK,
                class: EntryClass::ADJUSTING,
                effective_date: self.date,
                document_date: None,
                description: Erasable::seal(
                    &"FX boundary fixture".to_string(),
                    None,
                    &SealKey([2; 32]),
                    [3; 32],
                    [4; 24],
                ),
                effective_period: None,
                unit_totals: Vec::new(),
                legs: Vec::new(),
                control: None,
                base_totals: None,
                idempotency_key: b"fx-boundary".to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([5; 32]),
                    intent_kind: 1,
                },
                principal_ref: VId(7),
                session_ref: None,
                evidence: Vec::new(),
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            }
        }
    }

    fn assert_overflow(refusal: &Refusal, accumulator: &str) {
        assert_eq!(refusal.code, code::LIMIT_CEILING);
        assert_eq!(refusal.exit, exit::REFUSAL);
        assert!(refusal.cite.contains("FA-INV-06"));
        assert!(refusal.message.contains(accumulator), "{refusal}");
    }

    #[test]
    fn inactive_translation_preserves_rate_and_opening_balance_validation() {
        let mut fixture = FxFixture::new(1);
        let inactive = fixture.translate(&[], 0).unwrap();
        assert!(inactive.lines.is_empty());
        assert_eq!(inactive.total_assets_reporting, 0);
        assert_eq!(inactive.total_liabilities_reporting, 0);
        assert_eq!(inactive.translated_net_income_reporting, 0);
        assert_eq!(inactive.ending_retained_earnings_reporting, 0);
        assert_eq!(inactive.cta_schedule.ending_cumulative_cta_credit, 0);
        assert_ne!(inactive.certificate_digest, [0; 32]);
        assert_eq!(
            fixture.translate(&[], 1).unwrap_err().code,
            code::UNBALANCED
        );

        fixture.close.as_of = DateDay::from_ymd(2026, 1, 30).unwrap();
        assert_eq!(fixture.translate(&[], 0).unwrap_err().code, code::STRUCTURE);
    }

    #[test]
    fn a_line_with_a_recorded_transaction_amount_keeps_it_and_the_cta_takes_the_difference() {
        let fixture = FxFixture::new(2);
        let line = |kind, side, amount| TranslationInputLine {
            account: VId(match kind {
                TranslationItemKind::Asset => 1,
                TranslationItemKind::Expense => 2,
                _ => 3,
            }),
            kind,
            side,
            functional_amount: Amount::new(fixture.source, amount),
            is_current_period_activity: true,
            transaction_amount: None,
        };
        let mut lines = vec![
            line(TranslationItemKind::Asset, Side::Debit, 1_000),
            line(TranslationItemKind::Expense, Side::Debit, 500),
            line(TranslationItemKind::Liability, Side::Credit, 1_500),
        ];
        let converted = fixture.translate(&lines, 0).unwrap();
        assert_eq!(converted.lines[1].reporting_amount.mantissa, 1_000);
        assert_eq!(converted.cta_schedule.ending_cumulative_cta_credit, 0);

        // The other side recorded this purchase at 1,050 reporting units.
        lines[1].transaction_amount = Some(TransactionAmount {
            reporting: Amount::new(fixture.target, 1_050),
            evidence: [7; 32],
        });
        let fixed = fixture.translate(&lines, 0).unwrap();
        let expense = &fixed.lines[1];
        assert_eq!(expense.reporting_amount, Amount::new(fixture.target, 1_050));
        assert_eq!(expense.transaction_evidence, Some([7; 32]));
        // The line still names the rate its kind selects; the CTA schedule
        // prices the same functional amount at the closing rate.
        assert_eq!(expense.rate_purpose, FxRatePurpose::PeriodAverage);
        assert_eq!(fixed.total_expense_reporting, 1_050);
        assert_eq!(fixed.translated_net_income_reporting, -1_050);
        assert_eq!(fixed.cta_schedule.period_net_income_spread, 50);
        assert_eq!(fixed.cta_schedule.ending_cumulative_cta_credit, 50);
        assert_eq!(
            fixed.total_assets_reporting,
            converted.total_assets_reporting
        );
        assert_ne!(fixed.certificate_digest, converted.certificate_digest);

        let cx = asupersync::Cx::detached_cancel_context();
        let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(1_000_000, 0), 4096);
        verify_translation_certificate(
            &mut budget,
            &fixed,
            &lines,
            &fixture.close,
            &fixture.average,
            &[],
            0,
            &fixture.units,
        )
        .unwrap();
        let mut other_source = lines.clone();
        other_source[1].transaction_amount = Some(TransactionAmount {
            reporting: Amount::new(fixture.target, 1_050),
            evidence: [8; 32],
        });
        let moved = fixture.translate(&other_source, 0).unwrap();
        assert_ne!(moved.certificate_digest, fixed.certificate_digest);
        let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(1_000_000, 0), 4096);
        assert!(
            verify_translation_certificate(
                &mut budget,
                &fixed,
                &other_source,
                &fixture.close,
                &fixture.average,
                &[],
                0,
                &fixture.units,
            )
            .is_err(),
            "a certificate is bound to the source of its transaction amount"
        );

        for refused in [
            Amount::new(fixture.source, 1_050),
            Amount::new(fixture.target, 0),
        ] {
            let mut wrong = lines.clone();
            wrong[1].transaction_amount = Some(TransactionAmount {
                reporting: refused,
                evidence: [7; 32],
            });
            assert_eq!(
                fixture.translate(&wrong, 0).unwrap_err().code,
                code::STRUCTURE
            );
        }
    }

    #[test]
    fn translation_overflow_is_refused() {
        let fixture = FxFixture::new(2);
        // Every source amount, source-side total, and converted line fits.
        // Only the second reporting-asset accumulation exceeds i128::MAX.
        let lines = fixture.lines(i128::MAX / 4 + 1);
        let error = fixture.translate(&lines, 0).unwrap_err();
        assert_overflow(&error, "reporting assets");

        // A later offset cannot rescue an overflowing intermediate fold.
        let mut offsetting = lines;
        offsetting[2].kind = TranslationItemKind::Asset;
        assert_overflow(
            &fixture.translate(&offsetting, 0).unwrap_err(),
            "reporting assets",
        );

        let mut underflow = fixture.lines(i128::MAX / 4 + 1);
        for line in &mut underflow {
            line.side = line.side.flipped();
        }
        let mut extra = underflow[0].clone();
        extra.functional_amount.mantissa = 1;
        underflow.insert(2, extra.clone());
        extra.kind = TranslationItemKind::Liability;
        extra.side = Side::Debit;
        underflow.push(extra);
        assert_overflow(
            &fixture.translate(&underflow, 0).unwrap_err(),
            "reporting assets",
        );

        let within_range = fixture.translate(&fixture.lines(i128::MAX / 4), 0).unwrap();
        assert_eq!(within_range.total_assets_reporting, i128::MAX - 3);
        assert_eq!(within_range.total_liabilities_reporting, i128::MAX - 3);
        assert_eq!(within_range.cta_schedule.ending_cumulative_cta_credit, 0);
    }

    #[test]
    fn remeasurement_overflow_is_refused() {
        let fixture = FxFixture::new(2);
        let error = fixture
            .remeasure(&fixture.remeasurement_lines(i128::MAX / 4 + 1), 0)
            .unwrap_err();
        assert_overflow(&error, "remeasured balance sheet");
        // Although the complete BS nets to zero, the declared left fold must
        // refuse its overflowing intermediate debits before later credits.
        let within_range = fixture
            .remeasure(&fixture.remeasurement_lines(i128::MAX / 4), 0)
            .unwrap();
        assert_eq!(within_range.pre_fx_net_income_functional, 0);
        assert_eq!(within_range.delta_remeasurement_gain_credit, 0);
        assert_eq!(within_range.ending_retained_earnings_functional, 0);

        // MIN is a lawful signed reporting result when each fold fits; it
        // becomes unrepresentable only when a positive posting magnitude is
        // required. Do not reject all negative boundary results.
        let mut minimum_income = fixture.remeasurement_lines(i128::MAX / 4 + 1);
        for line in &mut minimum_income {
            if line.side == Side::Debit {
                line.account_type = AccountType::EXPENSE;
                line.basis = RemeasurementBasis::FlowAverage;
            } else {
                line.account_type = AccountType::ASSET;
            }
        }
        let minimum = fixture.remeasure(&minimum_income, 0).unwrap();
        assert_eq!(minimum.pre_fx_net_income_functional, i128::MIN);
        assert_eq!(minimum.delta_remeasurement_gain_credit, 0);
        assert_eq!(minimum.ending_retained_earnings_functional, i128::MIN);
    }

    #[test]
    fn minimum_retained_earnings_and_unrepresentable_conversion_are_refused() {
        let fixture = FxFixture::new(1);
        assert_overflow(
            &fixture.translate(&fixture.lines(1), i128::MIN).unwrap_err(),
            "prior functional retained earnings",
        );
        assert_overflow(
            &fixture
                .remeasure(&fixture.remeasurement_lines(1), i128::MIN)
                .unwrap_err(),
            "prior record retained earnings",
        );
        let double = FxFixture::new(2);
        assert_overflow(
            &double.translate(&double.lines(i128::MAX), 0).unwrap_err(),
            "converted amount",
        );
    }

    #[test]
    fn fx_posting_plans_refuse_unrepresentable_leg_magnitudes() {
        let fixture = FxFixture::new(1);
        let mut statement = fixture.translate(&fixture.lines(1), 0).unwrap();
        statement.cta_schedule.ending_cumulative_cta_credit = i128::MIN;
        let error = plan_cta_deconsolidation_recycling(
            fixture.template(),
            &statement,
            VId(11),
            VId(12),
            &fixture.close,
            Vec::new(),
            &fixture.units,
        )
        .unwrap_err();
        assert_overflow(&error, "CTA recycling leg");

        let mut run = fixture
            .remeasure(&fixture.remeasurement_lines(1), 0)
            .unwrap();
        run.delta_remeasurement_gain_credit = i128::MIN;
        let error = plan_remeasurement_entry(
            fixture.template(),
            &run,
            VId(11),
            VId(12),
            &fixture.close,
            &fixture.average,
            &[],
            Vec::new(),
            &fixture.units,
        )
        .unwrap_err();
        assert_overflow(&error, "remeasurement gain/loss leg");
    }

    /// Every rate here quotes the coarse euro. A balance stated in the finer
    /// one converts at the same rates to the same dollars (plan §4.4).
    #[test]
    fn a_rate_holds_for_every_precision_version_of_its_currency() {
        let mut fixture = FxFixture::new(2);
        let coarse = fixture.source;
        let mut unit = fixture.units.get(coarse).unwrap().clone();
        unit.version = 1;
        unit.scale = 4;
        let finer = fixture.units.register(unit).unwrap();

        let acquisition_date = DateDay::from_ymd(2026, 1, 15).unwrap();
        let hist_doc = FxRateDocument::new(
            FxRateTerms {
                base_unit: fixture.target,
                quote_unit: coarse,
                rate_num: 1,
                rate_den: 1,
                rounding: RoundingLaw::HalfEven,
            },
            acquisition_date,
            1,
            FxRatePurpose::SpotClose,
            "historical rate",
        )
        .unwrap();
        let remeasure = |unit: UnitId, amounts: [i128; 3]| {
            let lines: Vec<_> = [
                (
                    AccountType::ASSET,
                    RemeasurementBasis::MonetaryClosing,
                    Side::Debit,
                ),
                (
                    AccountType::EQUITY,
                    RemeasurementBasis::NonMonetaryHistorical { acquisition_date },
                    Side::Credit,
                ),
                (
                    AccountType::REVENUE,
                    RemeasurementBasis::FlowAverage,
                    Side::Credit,
                ),
            ]
            .into_iter()
            .zip(amounts)
            .map(
                |((account_type, basis, side), amount)| RemeasurementInputLine {
                    account: VId(1),
                    account_type,
                    basis,
                    side,
                    record_amount: Amount::new(unit, amount),
                },
            )
            .collect();
            let cx = asupersync::Cx::detached_cancel_context();
            let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(1_000_000, 0), 4096);
            remeasure_temporal(
                &mut budget,
                "2026-01",
                fixture.date,
                unit,
                fixture.target,
                &lines,
                &fixture.close,
                &fixture.average,
                std::slice::from_ref(&hist_doc),
                0,
                0,
                0,
                &fixture.units,
            )
            .unwrap()
        };
        let dollars = |run: &RemeasurementRunResult| -> Vec<Amount> {
            run.lines
                .iter()
                .map(|line| line.functional_amount)
                .collect()
        };
        let before = remeasure(coarse, [100, 80, 20]);
        let after = remeasure(finer, [10_000, 8_000, 2_000]);
        assert_eq!(dollars(&after), dollars(&before));
        assert_ne!(after.delta_remeasurement_gain_credit, 0);
        assert_eq!(
            after.delta_remeasurement_gain_credit,
            before.delta_remeasurement_gain_credit
        );
        plan_remeasurement_entry(
            fixture.template(),
            &after,
            VId(11),
            VId(12),
            &fixture.close,
            &fixture.average,
            std::slice::from_ref(&hist_doc),
            Vec::new(),
            &fixture.units,
        )
        .unwrap();

        let translated = |fixture: &FxFixture, amount: i128| -> Vec<Amount> {
            let statement = fixture.translate(&fixture.lines(amount), 0).unwrap();
            statement
                .lines
                .iter()
                .map(|line| line.reporting_amount)
                .collect()
        };
        let before = translated(&fixture, 10);
        fixture.source = finer;
        assert_eq!(translated(&fixture, 1_000), before);
        let mut statement = fixture.translate(&fixture.lines(1_000), 0).unwrap();
        statement.cta_schedule.ending_cumulative_cta_credit = 5;
        plan_cta_deconsolidation_recycling(
            fixture.template(),
            &statement,
            VId(11),
            VId(12),
            &fixture.close,
            Vec::new(),
            &fixture.units,
        )
        .unwrap();
    }

    #[test]
    fn fx_posting_plans_refuse_mismatched_or_wrong_currency_rate_documents() {
        let fixture = FxFixture::new(2);
        let gbp = fixture.units.lookup("GBP").unwrap();
        let other_date = DateDay::from_ymd(2026, 1, 15).unwrap();
        let hist_doc = FxRateDocument::new(
            FxRateTerms {
                base_unit: fixture.target,
                quote_unit: fixture.source,
                rate_num: 1,
                rate_den: 1,
                rounding: RoundingLaw::HalfEven,
            },
            other_date,
            1,
            FxRatePurpose::SpotClose,
            "historical rate",
        )
        .unwrap();
        let wrong_quote_close = FxRateDocument::new(
            FxRateTerms {
                base_unit: fixture.target,
                quote_unit: gbp,
                rate_num: 2,
                rate_den: 1,
                rounding: RoundingLaw::HalfEven,
            },
            fixture.date,
            1,
            FxRatePurpose::PeriodClose,
            "wrong quote close",
        )
        .unwrap();
        let wrong_rate_close = FxRateDocument::new(
            FxRateTerms {
                base_unit: fixture.target,
                quote_unit: fixture.source,
                rate_num: 3,
                rate_den: 1,
                rounding: RoundingLaw::HalfEven,
            },
            fixture.date,
            1,
            FxRatePurpose::PeriodClose,
            "different rate close",
        )
        .unwrap();
        let wrong_rate_avg = FxRateDocument::new(
            FxRateTerms {
                base_unit: fixture.target,
                quote_unit: fixture.source,
                rate_num: 3,
                rate_den: 1,
                rounding: RoundingLaw::HalfEven,
            },
            fixture.date,
            1,
            FxRatePurpose::PeriodAverage,
            "different rate average",
        )
        .unwrap();

        // CTA recycling: positive control + wrong quote currency + wrong rate commit.
        let mut statement = fixture.translate(&fixture.lines(10), 0).unwrap();
        statement.cta_schedule.ending_cumulative_cta_credit = 5;
        assert!(
            plan_cta_deconsolidation_recycling(
                fixture.template(),
                &statement,
                VId(11),
                VId(12),
                &fixture.close,
                Vec::new(),
                &fixture.units,
            )
            .is_ok()
        );
        assert!(
            plan_cta_deconsolidation_recycling(
                fixture.template(),
                &statement,
                VId(11),
                VId(12),
                &wrong_quote_close,
                Vec::new(),
                &fixture.units,
            )
            .is_err()
        );
        assert!(
            plan_cta_deconsolidation_recycling(
                fixture.template(),
                &statement,
                VId(11),
                VId(12),
                &wrong_rate_close,
                Vec::new(),
                &fixture.units,
            )
            .is_err()
        );
        // Earlier-than-period_end deconsolidation refuses; later deconsolidation with matching pair succeeds.
        let earlier_date = DateDay::from_ymd(2026, 1, 20).unwrap();
        let earlier_close = FxRateDocument::new(
            FxRateTerms {
                base_unit: fixture.target,
                quote_unit: fixture.source,
                rate_num: 2,
                rate_den: 1,
                rounding: RoundingLaw::HalfEven,
            },
            earlier_date,
            1,
            FxRatePurpose::PeriodClose,
            "earlier close",
        )
        .unwrap();
        let mut earlier_tpl = fixture.template();
        earlier_tpl.effective_date = earlier_date;
        assert!(
            plan_cta_deconsolidation_recycling(
                earlier_tpl,
                &statement,
                VId(11),
                VId(12),
                &earlier_close,
                Vec::new(),
                &fixture.units,
            )
            .is_err()
        );
        let later_date = DateDay::from_ymd(2026, 2, 28).unwrap();
        let later_close = FxRateDocument::new(
            FxRateTerms {
                base_unit: fixture.target,
                quote_unit: fixture.source,
                rate_num: 3,
                rate_den: 1,
                rounding: RoundingLaw::HalfEven,
            },
            later_date,
            1,
            FxRatePurpose::PeriodClose,
            "later deconsolidation close",
        )
        .unwrap();
        let mut later_tpl = fixture.template();
        later_tpl.effective_date = later_date;
        assert!(
            plan_cta_deconsolidation_recycling(
                later_tpl,
                &statement,
                VId(11),
                VId(12),
                &later_close,
                Vec::new(),
                &fixture.units,
            )
            .is_ok()
        );

        // Temporal remeasurement: include monetary, non-monetary historical, and average flow lines.
        let cx = asupersync::Cx::detached_cancel_context();
        let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(1_000_000, 0), 4096);
        let remeas_lines = vec![
            RemeasurementInputLine {
                account: VId(1),
                account_type: AccountType::ASSET,
                basis: RemeasurementBasis::MonetaryClosing,
                side: Side::Debit,
                record_amount: Amount::new(fixture.source, 100),
            },
            RemeasurementInputLine {
                account: VId(2),
                account_type: AccountType::EQUITY,
                basis: RemeasurementBasis::NonMonetaryHistorical {
                    acquisition_date: other_date,
                },
                side: Side::Credit,
                record_amount: Amount::new(fixture.source, 80),
            },
            RemeasurementInputLine {
                account: VId(3),
                account_type: AccountType::REVENUE,
                basis: RemeasurementBasis::FlowAverage,
                side: Side::Credit,
                record_amount: Amount::new(fixture.source, 20),
            },
        ];
        let run = remeasure_temporal(
            &mut budget,
            "2026-01",
            fixture.date,
            fixture.source,
            fixture.target,
            &remeas_lines,
            &fixture.close,
            &fixture.average,
            std::slice::from_ref(&hist_doc),
            0,
            0,
            0,
            &fixture.units,
        )
        .unwrap();
        assert_ne!(run.delta_remeasurement_gain_credit, 0);

        // Positive control succeeds.
        assert!(
            plan_remeasurement_entry(
                fixture.template(),
                &run,
                VId(11),
                VId(12),
                &fixture.close,
                &fixture.average,
                std::slice::from_ref(&hist_doc),
                Vec::new(),
                &fixture.units,
            )
            .is_ok()
        );
        // Wrong quote currency, wrong closing/average commit, missing or duplicate historical docs refuse.
        assert!(
            plan_remeasurement_entry(
                fixture.template(),
                &run,
                VId(11),
                VId(12),
                &wrong_quote_close,
                &fixture.average,
                std::slice::from_ref(&hist_doc),
                Vec::new(),
                &fixture.units,
            )
            .is_err()
        );
        assert!(
            plan_remeasurement_entry(
                fixture.template(),
                &run,
                VId(11),
                VId(12),
                &wrong_rate_close,
                &fixture.average,
                std::slice::from_ref(&hist_doc),
                Vec::new(),
                &fixture.units,
            )
            .is_err()
        );
        assert!(
            plan_remeasurement_entry(
                fixture.template(),
                &run,
                VId(11),
                VId(12),
                &fixture.close,
                &wrong_rate_avg,
                std::slice::from_ref(&hist_doc),
                Vec::new(),
                &fixture.units,
            )
            .is_err()
        );
        assert!(
            plan_remeasurement_entry(
                fixture.template(),
                &run,
                VId(11),
                VId(12),
                &fixture.close,
                &fixture.average,
                &[],
                Vec::new(),
                &fixture.units,
            )
            .is_err()
        );
        assert!(
            plan_remeasurement_entry(
                fixture.template(),
                &run,
                VId(11),
                VId(12),
                &fixture.close,
                &fixture.average,
                &[hist_doc.clone(), hist_doc],
                Vec::new(),
                &fixture.units,
            )
            .is_err()
        );
    }

    #[test]
    fn quantity_units_are_excluded_and_unvalued_pairs_cancel_only_together() {
        use fa_model::{
            EntryOrigin, EntryRef, Erasable, Id128, Oid, Pending, SealKey, Supersession,
        };
        use fa_time::FiscalCalendar;

        let units = UnitRegistry::with_defaults();
        let usd = units.lookup("USD").unwrap();
        let eur = units.lookup("EUR").unwrap();
        let btc = units.lookup("BTC").unwrap();
        let share = units.lookup("SHARE").unwrap();
        let hour = units.lookup("HOUR").unwrap();
        let each = units.lookup("EACH").unwrap();

        assert_eq!(
            unit_functional_role(units.get(usd).unwrap().kind),
            FunctionalUnitRole::Monetary
        );
        assert_eq!(
            unit_functional_role(units.get(eur).unwrap().kind),
            FunctionalUnitRole::Monetary
        );
        assert_eq!(
            unit_functional_role(units.get(btc).unwrap().kind),
            FunctionalUnitRole::Quantity
        );
        assert_eq!(
            unit_functional_role(units.get(share).unwrap().kind),
            FunctionalUnitRole::Quantity
        );
        assert_eq!(
            unit_functional_role(units.get(hour).unwrap().kind),
            FunctionalUnitRole::Quantity
        );
        assert_eq!(
            unit_functional_role(units.get(each).unwrap().kind),
            FunctionalUnitRole::Quantity
        );

        let spec = BookSpec {
            book_id: Id128([9; 16]),
            name: "Fx32".into(),
            base_unit: usd,
            calendar: FiscalCalendar::monthly("cy", 1, 1).unwrap(),
            time_zone_policy: None,
            opening_date: None,
            entities: Vec::new(),
        };
        let seal_key = SealKey([0x44; 32]);
        let mk_entry = |key: &[u8],
                        class: EntryClass,
                        legs: Vec<LegPayload>,
                        sup: Option<Supersession>| {
            let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
            let proposal = EntryPayload {
                schema_minor: 0,
                book_id: spec.book_id,
                branch_id: Id128::TRUNK,
                class,
                effective_date: DateDay::from_ymd(2026, 3, 10).unwrap(),
                document_date: None,
                description: Erasable::seal(&"test".to_string(), None, &seal_key, [1; 32], [2; 24]),
                effective_period: None,
                legs,
                control: None,
                unit_totals,
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([1; 32]),
                    intent_kind: 1,
                },
                principal_ref: VId(1),
                session_ref: None,
                evidence: Vec::new(),
                supersession: sup.into_iter().collect(),
                pending: (class == EntryClass::PENDING).then_some(Pending {
                    timeout_ns: None,
                    resolution_of: None,
                    disposition: None,
                }),
                external_ids: Vec::new(),
                tags: Vec::new(),
                extensions: Vec::new(),
            };
            proposal.seal(Vec::new(), None).unwrap()
        };
        let leg = |acct: u128, side: Side, unit: UnitId, mantissa: i128| {
            LegPayload::simple(side, VId(acct), Amount::new(unit, mantissa))
        };

        // 1. Share lot + hour legs are excluded and counted, not refused as ProjectionDrift.
        let lot_entry = mk_entry(
            b"lot",
            EntryClass::ORIGINAL,
            vec![
                leg(1400, Side::Debit, share, 10_000_000),
                leg(1401, Side::Credit, share, 10_000_000),
                leg(6200, Side::Debit, hour, 400),
                leg(2200, Side::Credit, hour, 400),
                leg(1402, Side::Debit, usd, 100_000),
                leg(1000, Side::Credit, usd, 100_000),
            ],
            None,
        );
        let mut cells = BTreeMap::new();
        let mut excluded = BTreeMap::new();
        let empty = UnvaluedPairs::default();
        add_functional_entry(
            &mut cells,
            &spec,
            &units,
            VId(101),
            &lot_entry,
            "FY2026-P03",
            (CommitSeq(1), CommitSeq(1)),
            None,
            &empty,
            &mut excluded,
        )
        .unwrap();
        assert_eq!(excluded.get("SHARE"), Some(&2));
        assert_eq!(excluded.get("HOUR"), Some(&2));
        assert_eq!(cells.len(), 2);

        // 2. A sale in euros without its value, its reversal, and that
        // reversal's own reversal: each takes back the one before it exactly.
        let euros = |receivable: Side, cents: i128| {
            vec![
                leg(1200, receivable, eur, cents),
                leg(4000, receivable.flipped(), eur, cents),
            ]
        };
        let taking_back = |vid: u128, entry: &Entry, receivable: Side| {
            mk_entry(
                format!("reversal of {vid}").as_bytes(),
                EntryClass::REVERSAL,
                euros(receivable, 10_001),
                Some(Supersession {
                    kind: SupersessionKind::Reverses,
                    target: EntryRef {
                        vid: VId(vid),
                        entry_digest: entry.entry_digest,
                    },
                    reason_code: 1,
                }),
            )
        };
        let sale = mk_entry(
            b"euro sale",
            EntryClass::ORIGINAL,
            euros(Side::Debit, 10_001),
            None,
        );
        let reversal = taking_back(201, &sale, Side::Credit);
        let again = taking_back(202, &reversal, Side::Debit);
        let book = [
            (VId(201), sale, CommitSeq(2)),
            (VId(202), reversal, CommitSeq(3)),
            (VId(203), again, CommitSeq(4)),
        ];
        // The cells of a report over `covered`, or its refusal.
        let report = |covered: &[u128], book: &[(VId, Entry, CommitSeq)]| {
            let selected: Vec<(VId, &Entry)> = book
                .iter()
                .filter(|(vid, _, _)| covered.contains(&vid.0))
                .map(|(vid, entry, _)| (*vid, entry))
                .collect();
            let unvalued = UnvaluedPairs::of(&spec, &units, &selected, book);
            let mut cells = BTreeMap::new();
            for (vid, entry) in selected {
                match add_functional_entry(
                    &mut cells,
                    &spec,
                    &units,
                    vid,
                    entry,
                    "FY2026-P03",
                    (CommitSeq(2), CommitSeq(4)),
                    None,
                    &unvalued,
                    &mut BTreeMap::new(),
                ) {
                    Ok(()) => {}
                    Err(RegisterError::Unvalued(refusal)) => return Err(*refusal),
                    Err(error) => panic!("{covered:?}: {error}"),
                }
            }
            Ok(cells.len())
        };
        let named = |vid: u128| format!("{vid:032x}");

        // The sale alone is refused, with the command that gives it its value.
        let refusal = report(&[201], &book[..1]).unwrap_err();
        assert_eq!(
            (refusal.code, refusal.exit),
            (code::FOREIGN_UNVALUED, exit::REFUSAL)
        );
        assert!(
            refusal.message.starts_with(&format!(
                "entry {} leg 0 is in EUR and carries no value in USD",
                named(201)
            )),
            "{refusal}"
        );
        assert!(
            refusal
                .fix
                .contains(&format!("fa replace {} --reason", named(201))),
            "{}",
            refusal.fix
        );
        // Beside its reversal it comes to nothing. A report over one of the two
        // is refused and names the other.
        assert_eq!(report(&[201, 202], &book[..2]), Ok(0));
        for (covered, other) in [(201, 202), (202, 201)] {
            let refusal = report(&[covered], &book[..2]).unwrap_err();
            assert!(refusal.message.contains(&named(covered)), "{refusal}");
            assert!(
                refusal.message.contains(&format!(
                    "entry {} is its exact opposite, and this report covers only one",
                    named(other)
                )),
                "{refusal}"
            );
        }
        // Once the reversal is itself reversed the sale stands again: the
        // third entry needs its value, and no pair hides it.
        let refusal = report(&[201, 202, 203], &book).unwrap_err();
        assert!(
            refusal
                .message
                .starts_with(&format!("entry {} leg 0", named(203))),
            "{refusal}"
        );
        assert!(!refusal.message.contains("opposite"), "{refusal}");
        assert_eq!(report(&[202, 203], &book), Ok(0));
        assert_eq!(report(&[201, 202], &book), Ok(0));
        // The first two cancel each other, so a report that covers only the
        // third names no opposite: the third can still be replaced.
        let refusal = report(&[203], &book).unwrap_err();
        assert!(!refusal.message.contains("opposite"), "{refusal}");
        assert!(
            refusal
                .fix
                .contains(&format!("fa replace {} --reason", named(203))),
            "{}",
            refusal.fix
        );
        let refusal = report(&[202], &book).unwrap_err();
        assert!(
            refusal
                .message
                .contains(&format!("entry {} is its exact opposite", named(201))),
            "{refusal}"
        );
        // One batch records both reversals under one sequence, and the second
        // may sort before the first: the sale still counts once.
        let reversal = book[1].1.clone();
        let batch = [
            (VId(201), book[0].1.clone(), CommitSeq(2)),
            (
                VId(202),
                taking_back(203, &reversal, Side::Debit),
                CommitSeq(3),
            ),
            (VId(203), reversal, CommitSeq(3)),
        ];
        let refusal = report(&[201, 202, 203], &batch).unwrap_err();
        assert!(
            refusal
                .message
                .starts_with(&format!("entry {} leg 0", named(202))),
            "{refusal}"
        );

        // A hold is voided and entered again; `fa replace` takes no hold.
        let hold = mk_entry(b"hold", EntryClass::PENDING, euros(Side::Debit, 500), None);
        let refusal = report(&[301], &[(VId(301), hold, CommitSeq(5))]).unwrap_err();
        assert!(
            refusal.fix.starts_with("void the hold with `fa resolve"),
            "{}",
            refusal.fix
        );
    }
}
