//! Prepublication representability, independent of derived registers.
//!
//! The interim implementation folds the final transaction overlay. Its full
//! vertex scan retains the substrate's insertion/read witnesses for staged
//! batches. A prepared post checks the current prefix under the database's
//! exclusive publication borrow without adding unrelated old-basis witnesses.
//! No balance is persisted.
//! Each account/unit stock gross column bounds its period, entity and dimension
//! subsets because monetary legs are nonnegative. Cross-account report totals
//! are not registered cells and are deliberately outside this admission law.
//! The same final-state check bounds each period's unresolved Pending entries
//! by the retained register/checkpoint format's `max_batch_entries` limit.
//! Releases are applied before new holds, and a pre-existing over-cap period
//! can still be repaired by a publication that does not increase its count.

use std::collections::{BTreeMap, BTreeSet};

use fa_model::symbols::{label, property};
use fa_model::{Entry, EntryClass, EntryOrigin, EntryPayload, Id128, LegPayload};
use fa_money::{Side, UnitId};
use fgdb::{Database, VertexRow, WriteTxn, WriteTxnError};
use fgdb_delta_types::{DeltaRow, ElementId};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, MarkerRef, VId};

use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{AccountRow, ScalarReads as _};

type PendingCounts = BTreeMap<String, usize>;
type PendingOrigin = (fa_time::DateDay, Option<String>);

fn pending_origin(entry: &Entry) -> PendingOrigin {
    (
        entry.proposal.effective_date,
        entry
            .proposal
            .effective_period
            .as_ref()
            .map(|period| period.code.clone()),
    )
}

fn pending_period(origin: &PendingOrigin, calendar: &fa_time::FiscalCalendar) -> Option<String> {
    let periods = calendar
        .fiscal_year_of(origin.0)
        .and_then(|year| calendar.periods_for_year(year))
        .ok()?;
    fa_time::resolve_period(&periods, origin.0, origin.1.as_deref())
        .ok()
        .map(|period| period.code.clone())
}

fn change_pending_count(
    counts: &mut PendingCounts,
    baseline: Option<&PendingCounts>,
    period: &str,
    remove: bool,
) -> bool {
    let count = counts.entry(period.into()).or_insert_with(|| {
        baseline
            .and_then(|counts| counts.get(period).copied())
            .unwrap_or_default()
    });
    let Some(next) = (if remove {
        count.checked_sub(1)
    } else {
        count.checked_add(1)
    }) else {
        return false;
    };
    *count = next;
    true
}

/// Adjust only an actual Pending entry's origin period. Expiry alone never
/// removes a reservation: its journaled Resolution releases it, possibly in
/// a different period. `baseline` supplies untouched counts for a sparse
/// admission overlay; a retained summary folds without one.
fn fold_pending_count(
    counts: &mut PendingCounts,
    baseline: Option<&PendingCounts>,
    entry: &Entry,
    calendar: &fa_time::FiscalCalendar,
    remove: bool,
) -> bool {
    if entry.proposal.class != EntryClass::PENDING {
        return true;
    }
    let Some(period) = pending_period(&pending_origin(entry), calendar) else {
        return false;
    };
    change_pending_count(counts, baseline, &period, remove)
}

/// Only growth past the limit is refused. Retained books from before this
/// admission law may already exceed it; an ordinary post or a release must
/// not block the resolutions needed to make their cache representable again.
fn pending_count_refusal(
    before: &PendingCounts,
    after: &PendingCounts,
    maximum: usize,
    at: CommitSeq,
) -> Option<Refusal> {
    after.iter().find_map(|(period, &count)| {
        (count > maximum && count > before.get(period).copied().unwrap_or_default()).then(|| {
            Refusal::new(
                code::REGISTER_CAPACITY,
                exit::REFUSAL,
                format!(
                    "period {period} would contain {count} unresolved Pending entries, exceeding max_batch_entries {maximum} for retained register continuation at guarded prefix {}",
                    at.0,
                ),
                "plan §5.3–§5.4; limits.toml max_batch_entries (unresolved holds per period)",
                "resolve or void existing Pending entries in this period, or include their valid Resolutions in the same atomic batch before adding more holds; a timeout frees capacity only after its journaled expiry Resolution",
            )
        })
    })
}

/// The (unit, functional, mantissa) cells one leg adds to: its native amount,
/// and its functional valuation in the base unit where it has one. Native-only
/// interim paths have no functional projection; absence is not a fabricated
/// zero valuation.
fn leg_columns(leg: &LegPayload, base: UnitId) -> Result<Vec<(UnitId, bool, i128)>, KernelError> {
    let functional = match leg.base_amount {
        Some(amount) if amount.unit == base && amount.mantissa >= 0 => {
            if leg.amount.unit == base && amount != leg.amount {
                return Err(KernelError::Corrupt(
                    "base-unit leg has inconsistent functional valuation".into(),
                ));
            }
            Some(amount.mantissa)
        }
        Some(_) => return Err(KernelError::Corrupt("invalid functional valuation".into())),
        None if leg.amount.unit == base => Some(leg.amount.mantissa),
        None => None,
    };
    Ok(
        std::iter::once((leg.amount.unit, false, leg.amount.mantissa))
            .chain(functional.map(|m| (base, true, m)))
            .collect(),
    )
}

/// The registered `max_register_mantissa`, parsed once per process.
fn maximum() -> Result<i128, KernelError> {
    static MAXIMUM: std::sync::OnceLock<Result<i128, String>> = std::sync::OnceLock::new();
    MAXIMUM
        .get_or_init(|| fa_registry::register_capacity_embedded().map_err(|e| e.to_string()))
        .clone()
        .map_err(KernelError::Corrupt)
}

pub(crate) fn accounts<'a>(proposals: impl IntoIterator<Item = &'a EntryPayload>) -> BTreeSet<VId> {
    proposals
        .into_iter()
        .flat_map(|p| p.legs.iter().map(|l| l.account_ref))
        .collect()
}

/// Called only after payload scope/authority admission. Restrict financial
/// evaluation, diagnostics, and point-read conflict witnesses to accounts in
/// the authorized proposed effects.
pub(crate) fn admit<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    ctx: &PurposeContexts,
    book_id: Id128,
    accounts: &BTreeSet<VId>,
    staged: impl IntoIterator<Item = VId>,
) -> Outcome<()> {
    admit_including(txn, db, ctx, book_id, accounts, staged, &[])
}

/// Re-evaluate a prepared post's financial effects at the publication frontier.
/// The caller retains `&mut Database` through this synchronous check and the
/// immediately following native commit: the substrate's single writer lease
/// and Rust borrow exclude another publication between them. The fresh read
/// transaction is aborted, not substituted for the preparation's original
/// period, authority, policy, identity and accounting witnesses.
pub(crate) fn admit_publication<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book_id: Id128,
    entries: &[(VId, &Entry)],
) -> Outcome<()> {
    ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
    let accounts = accounts(entries.iter().map(|(_, entry)| &entry.proposal));
    let txn = db.begin(&ctx.txn())?;
    let outcome = admit_including(
        &txn,
        db,
        ctx,
        book_id,
        &accounts,
        std::iter::empty(),
        entries,
    );
    txn.abort();
    outcome
}

/// Automatic effects need a verdict before staging, so a blocked schedule
/// can be skipped without leaving any of its financial effects in the batch.
pub(crate) fn admit_addition<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    ctx: &PurposeContexts,
    staged: impl IntoIterator<Item = VId>,
    vid: VId,
    entry: &Entry,
) -> Outcome<()> {
    let accounts = accounts([&entry.proposal]);
    admit_including(
        txn,
        db,
        ctx,
        entry.proposal.book_id,
        &accounts,
        staged,
        &[(vid, entry)],
    )
}

fn admit_including<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    ctx: &PurposeContexts,
    book_id: Id128,
    accounts: &BTreeSet<VId>,
    staged: impl IntoIterator<Item = VId>,
    extra: &[(VId, &Entry)],
) -> Outcome<()> {
    admit_including_with_pending_limit(
        txn,
        db,
        ctx,
        book_id,
        accounts,
        staged,
        extra,
        fa_model::limits::MAX_BATCH_ENTRIES,
    )
}

/// One implementation for the registered limit and the small-domain native
/// boundary tests. No caller-facing API can change this limit.
#[allow(clippy::too_many_arguments)]
fn admit_including_with_pending_limit<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    ctx: &PurposeContexts,
    book_id: Id128,
    accounts: &BTreeSet<VId>,
    staged: impl IntoIterator<Item = VId>,
    extra: &[(VId, &Entry)],
    maximum_pending: usize,
) -> Outcome<()> {
    ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
    if accounts.is_empty() {
        return Ok(Ok(()));
    }
    for account in accounts {
        txn.vertex(db, *account)?;
    }
    let maximum = maximum()?;
    let spec = crate::genesis::read_book_spec_at(db, txn.basis())?
        .ok_or_else(|| KernelError::Corrupt("register capacity requires a book".into()))?;
    let base = spec.base_unit;
    let all_rows = crate::op_witness::vertices_at(db, txn.basis())?;
    let mut rows: BTreeMap<VId, _> = all_rows
        .into_iter()
        .filter(|row| row.labels.contains(&label::ENTRY))
        .map(|row| (row.vid, row))
        .collect();
    // Distinguish the committed prefix from this publication's overlay. A
    // repeated identity is never charged twice, including a prepared post
    // whose identity was published by an intervening writer.
    let committed: BTreeSet<_> = rows.keys().copied().collect();
    for vid in staged {
        if let Some(row) = txn.vertex(db, vid)?
            && row.labels.contains(&label::ENTRY)
        {
            rows.insert(vid, row);
        }
    }
    let mut entries = Vec::new();
    // Count a period across every account without retaining unrelated
    // holds' full monetary/evidence payloads in the amount-admission vector.
    let mut pending_origins = BTreeMap::new();
    let mut runs = BTreeMap::new();
    for row in rows.into_values() {
        ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
        let entry = crate::entry_storage::decode_staged(txn, db, &row)?;
        if entry.proposal.book_id != book_id || entry.proposal.branch_id != Id128::TRUNK {
            continue;
        }
        let pending = entry.proposal.class == EntryClass::PENDING;
        let relevant = entry.proposal.class == EntryClass::RESOLUTION
            || entry
                .proposal
                .legs
                .iter()
                .any(|l| accounts.contains(&l.account_ref));
        if !pending && !relevant {
            continue;
        }
        if !crate::migration::visible_in(txn, db, &entry, &mut runs)? {
            continue;
        }
        if pending {
            pending_origins.insert(row.vid, pending_origin(&entry));
        }
        if relevant {
            entries.push((row.vid, entry));
        }
    }
    for &(vid, entry) in extra {
        // An intervening publication may already have spent this identity.
        // The original transaction decides that race; never count it twice.
        if !entries.iter().any(|(existing, _)| *existing == vid)
            && crate::migration::visible_in(txn, db, entry, &mut runs)?
        {
            if entry.proposal.class == EntryClass::PENDING {
                pending_origins
                    .entry(vid)
                    .or_insert_with(|| pending_origin(entry));
            }
            entries.push((vid, entry.clone()));
        }
    }
    let mut resolved = BTreeSet::new();
    let mut previously_resolved = BTreeSet::new();
    for (vid, entry) in &entries {
        if entry.proposal.class == EntryClass::RESOLUTION {
            let target = entry
                .proposal
                .pending
                .as_ref()
                .and_then(|p| p.resolution_of)
                .ok_or_else(|| KernelError::Corrupt("resolution has no pending target".into()))?;
            resolved.insert(target.vid);
            if committed.contains(vid) {
                previously_resolved.insert(target.vid);
            }
        }
    }
    let mut prior_pending = PendingCounts::new();
    let mut final_pending = PendingCounts::new();
    for (vid, origin) in &pending_origins {
        let before = committed.contains(vid) && !previously_resolved.contains(vid);
        let after = !resolved.contains(vid);
        if !before && !after {
            continue;
        }
        let period = pending_period(origin, &spec.calendar)
            .ok_or_else(|| KernelError::Corrupt("invalid Pending period".into()))?;
        if (before && !change_pending_count(&mut prior_pending, None, &period, false))
            || (after && !change_pending_count(&mut final_pending, None, &period, false))
        {
            return Err(KernelError::Corrupt("Pending count overflow".into()));
        }
    }
    if let Some(refusal) =
        pending_count_refusal(&prior_pending, &final_pending, maximum_pending, txn.basis())
    {
        return Ok(Err(refusal));
    }
    // Resolve first: an old hold may have exceeded a prospective sum yet be
    // released in this same atomic publication, including across periods.
    let mut cells: BTreeMap<(VId, UnitId, bool), [i128; 4]> = BTreeMap::new();
    for (vid, entry) in entries {
        ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
        let pending = entry.proposal.class == EntryClass::PENDING;
        if pending && resolved.contains(&vid) {
            continue;
        }
        for leg in &entry.proposal.legs {
            if !accounts.contains(&leg.account_ref) {
                continue;
            }
            let column = usize::from(pending) * 2 + usize::from(leg.side == Side::Credit);
            for (unit, functional, mantissa) in leg_columns(leg, base)? {
                let cell = cells
                    .entry((leg.account_ref, unit, functional))
                    .or_default();
                let next = cell[column].checked_add(mantissa);
                if mantissa < 0 {
                    return Err(KernelError::Corrupt("negative register leg".into()));
                }
                let Some(next) = next.filter(|v| *v <= maximum) else {
                    // The names are for the reader only: the refusal stands
                    // whether or not the account or the units can be read.
                    let account = txn
                        .vertex(db, leg.account_ref)?
                        .and_then(|row| AccountRow::decode(&row).ok());
                    let units = crate::genesis::read_units(
                        db,
                        book_id,
                        &fa_money::UnitRegistry::with_defaults(),
                    )
                    .ok();
                    let shown = |mantissa: i128| {
                        units
                            .as_ref()
                            .and_then(|units| {
                                fa_money::Amount::new(unit, mantissa).try_render(units).ok()
                            })
                            .unwrap_or_else(|| format!("{mantissa} (unregistered unit {})", unit.0))
                    };
                    let refusal = Refusal::new(
                        code::REGISTER_CAPACITY,
                        exit::REFUSAL,
                        format!(
                            "{}: adding {} to the {} of {}{} would pass {}, the largest total the book can hold, at guarded prefix {}",
                            account
                                .as_ref()
                                .map_or_else(|| "an account".to_string(), AccountRow::shown),
                            shown(mantissa),
                            shown(cell[column]),
                            [
                                "posted debits",
                                "posted credits",
                                "pending debits",
                                "pending credits",
                            ][column],
                            if functional {
                                " in the book's functional currency"
                            } else {
                                ""
                            },
                            shown(maximum),
                            txn.basis().0
                        ),
                        "plan §5.2; limits.toml register_capacity",
                        "reduce the proposed gross activity; a reversal increases gross activity, so preserve any historical over-cap prefix for diagnosis rather than attempting a corrective reversal",
                    )
                    .at("entry", format!("{:032x}", vid.0));
                    return Ok(Err(match account {
                        Some(account) => refusal.at("account", account.locus()),
                        None => refusal,
                    }));
                };
                cell[column] = next;
            }
        }
    }
    Ok(Ok(()))
}

/// The gross columns of every committed entry of the book at one prefix,
/// carried between a long-lived book's own writes so admission reads only
/// what changed since (fa-rcw1). It is never more authoritative than the
/// scan: it only ever lets admission answer "fits" where the scan above would
/// answer the same, and every other case runs that scan.
#[derive(Clone, Debug)]
pub struct CapacityHistory {
    at: CommitSeq,
    /// The Chronicle marker of the commit at `at`: the summary is only ever
    /// carried forward on the database whose prefix it describes.
    marker: Option<MarkerRef>,
    /// `None` once the book holds something the summary cannot stand for: an
    /// entry that does not decode or whose leg is invalid, a column past the
    /// maximum, or a change to a committed entry. Migration visibility is
    /// summarized at this prefix and witnessed again for affected accounts.
    cells: Option<Cells>,
    /// The delta rows examined to carry this summary forward, or `None` when
    /// it was summarized from the whole book.
    carried_rows: Option<u64>,
    /// Work of the last admission attempt, separate from carrying the
    /// committed prefix. A carried prefix alone does not prove that admission
    /// avoided the literal scan.
    admission: SummaryAdmission,
}

impl CapacityHistory {
    /// The delta rows examined to carry this summary forward from the
    /// previous one, or `None` when the book was summarized in full (fa-rcw1's
    /// work witness: a carried post reads the new commits, not the book).
    #[must_use]
    pub fn carried_rows(&self) -> Option<u64> {
        self.carried_rows
    }

    /// The committed prefix this summary describes.
    #[must_use]
    pub fn verified_at(&self) -> CommitSeq {
        self.at
    }

    /// Whether admission can still answer from this summary.
    #[must_use]
    pub fn summarized(&self) -> bool {
        self.cells.is_some()
    }

    /// Whether the last carried admission answered from the summary rather
    /// than falling back to the literal whole-book capacity scan. This does
    /// not count the initial construction or later extension of the summary.
    #[must_use]
    pub fn admitted_from_summary(&self) -> bool {
        self.admission.fits
    }

    /// Original Pending targets point-read by the last carried admission.
    /// This excludes the earlier history extension and any literal fallback.
    #[must_use]
    pub fn resolution_targets_read(&self) -> usize {
        self.admission.targets_read
    }

    /// Migration runs point-witnessed for affected accounts by the last
    /// carried admission. This counts runs, never their imported chunks.
    #[must_use]
    pub fn migration_runs_read(&self) -> usize {
        self.admission.migration_runs_read
    }
}

#[derive(Clone, Debug, Default)]
struct SummaryAdmission {
    fits: bool,
    targets_read: usize,
    migration_runs_read: usize,
}

#[derive(Clone, Debug)]
struct Cells {
    book_id: Id128,
    base: UnitId,
    calendar: fa_time::FiscalCalendar,
    maximum: i128,
    columns: BTreeMap<(VId, UnitId, bool), [i128; 4]>,
    /// Outstanding holds by their own effective period, across all accounts.
    /// This is a disposable count of immutable facts, never an admission
    /// balance or a limit on the number of postings in the book.
    pending_counts: PendingCounts,
    /// Pending entries a committed Resolution released.
    released: BTreeSet<VId>,
    /// Both visible and hidden migration chunks depend on their run's body
    /// and state. Retain that exact row once per run, and index the accounts
    /// it can affect so ordinary admissions witness only relevant runs.
    migration_runs: BTreeMap<VId, VertexRow>,
    migration_accounts: BTreeMap<VId, BTreeSet<VId>>,
}

impl Cells {
    /// Apply the literal scan's migration predicate while retaining its
    /// dependencies even for staged, abandoned, or opening-summarized detail.
    /// A later Finalize or a changed run body invalidates these cells before
    /// they can be used at the new prefix.
    fn visible<V: asupersync::fs::Vfs + Clone>(
        &mut self,
        db: &Database<V>,
        entry: &Entry,
        at: CommitSeq,
        visibility: &mut BTreeMap<VId, crate::migration::RunVisibility>,
    ) -> Result<bool, KernelError> {
        if let EntryOrigin::Migration { run_ref, .. } = &entry.proposal.origin {
            if entry.proposal.class != EntryClass::MIGRATION {
                return Err(KernelError::Corrupt(
                    "non-Migration entry claims migration provenance".into(),
                ));
            }
            if !self.migration_runs.contains_key(run_ref) {
                let row = db
                    .vertex_at(*run_ref, at)?
                    .ok_or_else(|| KernelError::Corrupt("migration run is missing".into()))?;
                self.migration_runs.insert(*run_ref, row);
            }
            for leg in &entry.proposal.legs {
                self.migration_accounts
                    .entry(leg.account_ref)
                    .or_default()
                    .insert(*run_ref);
            }
        }
        crate::migration::visible_at(db, entry, at, visibility)
    }

    /// Add (or remove) `entry`'s legs; `false` when the summary can no
    /// longer stand for the scan.
    fn fold(&mut self, entry: &Entry, remove: bool) -> bool {
        if !fold_pending_count(
            &mut self.pending_counts,
            None,
            entry,
            &self.calendar,
            remove,
        ) {
            return false;
        }
        let pending = entry.proposal.class == EntryClass::PENDING;
        for leg in &entry.proposal.legs {
            let column = usize::from(pending) * 2 + usize::from(leg.side == Side::Credit);
            let Ok(cells) = leg_columns(leg, self.base) else {
                return false;
            };
            for (unit, functional, mantissa) in cells {
                if mantissa < 0 {
                    return false;
                }
                let cell = self
                    .columns
                    .entry((leg.account_ref, unit, functional))
                    .or_default();
                let next = if remove {
                    cell[column].checked_sub(mantissa)
                } else {
                    cell[column].checked_add(mantissa)
                };
                let Some(next) = next.filter(|v| (0..=self.maximum).contains(v)) else {
                    return false;
                };
                cell[column] = next;
            }
        }
        true
    }

    /// Fold newly committed entries: their releases first, so no column
    /// passes through a sum its final state does not have. `earlier` reads a
    /// pending entry committed before them.
    fn absorb(
        &mut self,
        entries: &[(VId, Entry)],
        mut earlier: impl FnMut(VId) -> Result<Result<Option<Entry>, ()>, KernelError>,
    ) -> Result<bool, KernelError> {
        let mut released = BTreeSet::new();
        for (_, entry) in entries {
            if entry.proposal.class == EntryClass::RESOLUTION {
                let Some(target) = entry
                    .proposal
                    .pending
                    .as_ref()
                    .and_then(|p| p.resolution_of)
                else {
                    return Ok(false);
                };
                released.insert(target.vid);
            }
        }
        // A rebuild may contain the entire history. Find its older release
        // targets in one pass instead of rescanning every entry per target.
        // Index only unresolved targets, so a history with few resolutions
        // does not allocate another index over all of its ordinary entries.
        let mut older: BTreeSet<_> = released.difference(&self.released).copied().collect();
        if !older.is_empty() {
            for (vid, _) in entries {
                older.remove(vid);
                if older.is_empty() {
                    break;
                }
            }
        }
        for target in older {
            let hold = match earlier(target)? {
                Ok(Some(hold)) => hold,
                Ok(None) => continue,
                Err(()) => return Ok(false),
            };
            if hold.proposal.class == EntryClass::PENDING && !self.fold(&hold, true) {
                return Ok(false);
            }
        }
        self.released.extend(released);
        for (vid, entry) in entries {
            if entry.proposal.class == EntryClass::PENDING && self.released.contains(vid) {
                continue;
            }
            if !self.fold(entry, false) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// This book's trunk entry at `vid` as of `at`, or `None` for another kind of
/// vertex, another book's entry, or an undecodable payload.
fn entry_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book_id: Id128,
    vid: VId,
    at: CommitSeq,
) -> Result<Result<Option<Entry>, ()>, KernelError> {
    let Some(row) = db.vertex_at(vid, at)? else {
        return Ok(Ok(None));
    };
    if !row.labels.contains(&label::ENTRY) {
        return Ok(Ok(None));
    }
    let Ok(entry) = crate::entry_storage::decode_at(db, &row, at) else {
        return Ok(Err(()));
    };
    if entry.proposal.book_id != book_id || entry.proposal.branch_id != Id128::TRUNK {
        return Ok(Ok(None));
    }
    Ok(Ok(Some(entry)))
}

/// Summarize the whole book at `at`, as the scan folds it for every account.
fn summarize<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book_id: Id128,
    at: CommitSeq,
) -> Result<CapacityHistory, KernelError> {
    let marker = crate::rows::marker_at_if_retained(db, at)?;
    let unusable = CapacityHistory {
        at,
        marker,
        cells: None,
        carried_rows: None,
        admission: SummaryAdmission::default(),
    };
    let Some(spec) = crate::genesis::read_book_spec_at(db, at)? else {
        return Ok(unusable);
    };
    let mut cells = Cells {
        book_id,
        base: spec.base_unit,
        calendar: spec.calendar,
        maximum: maximum()?,
        columns: BTreeMap::new(),
        pending_counts: PendingCounts::new(),
        released: BTreeSet::new(),
        migration_runs: BTreeMap::new(),
        migration_accounts: BTreeMap::new(),
    };
    let mut entries = Vec::new();
    let mut visibility = BTreeMap::new();
    let all_rows = crate::op_witness::vertices_at(db, at)?;
    for row in all_rows {
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
        match entry_at(db, book_id, row.vid, at)? {
            Ok(Some(entry)) => match cells.visible(db, &entry, at, &mut visibility) {
                Ok(true) => entries.push((row.vid, entry)),
                Ok(false) => {}
                // A bad unrelated run must not introduce a new verdict:
                // let the account-scoped literal admission decide it.
                Err(_) => return Ok(unusable),
            },
            Ok(None) => {}
            Err(()) => return Ok(unusable),
        }
    }
    if !cells.absorb(&entries, |_| Ok(Ok(None)))? {
        return Ok(unusable);
    }
    Ok(CapacityHistory {
        at,
        marker,
        cells: Some(cells),
        carried_rows: None,
        admission: SummaryAdmission::default(),
    })
}

/// `history` carried forward to `at` over the commits since, or `None` when
/// it cannot be (another database, a prefix behind it, a sequence gap): the
/// caller then summarizes the book afresh.
fn carry<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    history: CapacityHistory,
    at: CommitSeq,
) -> Result<Option<CapacityHistory>, KernelError> {
    if history.at > at
        || history.marker.is_none()
        || crate::rows::marker_at_if_retained(db, history.at)? != history.marker
    {
        return Ok(None);
    }
    let marker = crate::rows::marker_at_if_retained(db, at)?;
    let Some(mut cells) = history.cells else {
        // A book the summary could not stand for stays so: entries are
        // immutable, and every such cause persists.
        return Ok(Some(CapacityHistory {
            at,
            marker,
            cells: None,
            carried_rows: Some(0),
            admission: SummaryAdmission::default(),
        }));
    };
    let mut born = Vec::new();
    let mut usable = true;
    let mut migration_changed = false;
    let mut through = history.at.0;
    let mut examined = 0u64;
    let batches = match db.delta_since(history.at) {
        Ok(batches) => batches,
        Err(fgdb::ReadError::DeltaCursorRetired { .. }) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    for batch in batches {
        let seq = batch.commit_seq();
        if seq > at {
            break;
        }
        if through.checked_add(1) != Some(seq.0) {
            return Ok(None);
        }
        for coordinate in batch.coordinate_entries() {
            for delta in &coordinate.rows {
                ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
                examined = examined.saturating_add(1);
                match delta {
                    DeltaRow::CreateVertex { vid, labels, .. } => {
                        if labels.contains(&label::ENTRY) {
                            born.push(*vid);
                        }
                    }
                    DeltaRow::CreateEdge { .. }
                    | DeltaRow::DeleteEdge { .. }
                    | DeltaRow::Property {
                        elem: ElementId::Edge(_),
                        ..
                    } => {}
                    DeltaRow::Property {
                        elem: ElementId::Vertex(vid),
                        ..
                    }
                    | DeltaRow::LabelMembership { vid, .. }
                    | DeltaRow::DeleteVertex { vid, .. }
                        if cells.migration_runs.contains_key(vid) =>
                    {
                        // Finalize makes prior chunks visible without new
                        // Entry births. Rebuild once at this prefix instead
                        // of poisoning every later ordinary admission.
                        // Any other run mutation takes the same exact path.
                        migration_changed = true;
                    }
                    DeltaRow::LabelMembership { label: flipped, .. }
                        if *flipped == label::ENTRY
                            || *flipped == label::ENTRY_FRAGMENT
                            || *flipped == label::MIGRATION_RUN_FRAGMENT =>
                    {
                        usable = false;
                    }
                    DeltaRow::LabelMembership { vid, .. }
                    | DeltaRow::Property {
                        elem: ElementId::Vertex(vid),
                        ..
                    } => {
                        // Gross columns depend on the immutable root and all
                        // of its fragments (entry and migration-run). Even
                        // restoring identical fragment bytes changes their
                        // birth coordinate, beyond what the summary stands for.
                        if db.vertex_at(*vid, at)?.is_some_and(|row| {
                            row.labels.contains(&label::ENTRY)
                                || row.labels.contains(&label::ENTRY_FRAGMENT)
                                || row.labels.contains(&label::MIGRATION_RUN_FRAGMENT)
                        }) {
                            usable = false;
                        }
                    }
                    _ => usable = false,
                }
            }
        }
        through = seq.0;
    }
    if through != at.0 {
        return Ok(None);
    }
    if usable && migration_changed {
        return Ok(None);
    }
    if usable {
        let mut entries = Vec::new();
        let mut visibility = BTreeMap::new();
        for vid in born {
            match entry_at(db, cells.book_id, vid, at)? {
                Ok(Some(entry)) => match cells.visible(db, &entry, at, &mut visibility) {
                    Ok(true) => entries.push((vid, entry)),
                    Ok(false) => {}
                    Err(_) => {
                        usable = false;
                        break;
                    }
                },
                Ok(None) => {}
                Err(()) => {
                    usable = false;
                    break;
                }
            }
        }
        let book_id = cells.book_id;
        usable = usable && cells.absorb(&entries, |vid| entry_at(db, book_id, vid, history.at))?;
    }
    Ok(Some(CapacityHistory {
        at,
        marker,
        cells: usable.then_some(cells),
        carried_rows: Some(examined),
        admission: SummaryAdmission::default(),
    }))
}

/// Whether the summarized columns plus the staged and proposed legs fit, for
/// the affected accounts. `true` only where the scan would also admit: every
/// migration run retains its summarized visibility, every leg is valid, and
/// every final column is within the maximum.
/// Resolutions remove their original Pending vectors before any additions,
/// including new holds in the same atomic batch. Only columns touched by
/// these effects are copied from the summary; unrelated history is not read.
/// Anything this shortcut cannot prove still receives the original scan and
/// its original first error. The scan's account witnesses are retained.
#[allow(clippy::too_many_arguments)]
fn fits<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    cells: &Cells,
    book_id: Id128,
    accounts: &BTreeSet<VId>,
    staged: &[VId],
    extra: Option<(VId, &Entry)>,
    maximum_pending: usize,
) -> Result<SummaryAdmission, KernelError> {
    let mut admission = SummaryAdmission::default();
    for account in accounts {
        txn.vertex(db, *account)?;
    }
    if cells.book_id != book_id || cells.maximum != maximum()? {
        return Ok(admission);
    }
    match crate::genesis::read_book_spec_at(db, txn.basis())? {
        Some(spec) if spec.base_unit == cells.base && spec.calendar == cells.calendar => {}
        _ => return Ok(admission),
    }
    let runs: BTreeSet<_> = accounts
        .iter()
        .filter_map(|account| cells.migration_accounts.get(account))
        .flatten()
        .copied()
        .collect();
    for run in runs {
        admission.migration_runs_read = admission.migration_runs_read.saturating_add(1);
        let Some(expected) = cells.migration_runs.get(&run) else {
            return Ok(admission);
        };
        let Some(current) = txn.vertex(db, run)? else {
            return Ok(admission);
        };
        // These are the same full-row and state point witnesses that
        // visible_in retains in the literal path. A staged transition or
        // changed body must be judged by that path, never stale totals.
        let state = txn.vertex_scalar(db, run, property::STATE)?;
        if current.labels != expected.labels
            || current.props != expected.props
            || current.created_at != expected.created_at
            || current.birth_ordinal != expected.birth_ordinal
            || current.retired_at != expected.retired_at
            || state.as_ref() != crate::rows::prop(expected, property::STATE)
        {
            return Ok(admission);
        }
    }
    // The literal scan overlays staged identities in a map. Preserve that
    // set rather than charging a repeated staged identity more than once.
    let mut proposed = BTreeMap::new();
    for vid in staged {
        if let Some(row) = txn.vertex(db, *vid)?
            && row.labels.contains(&label::ENTRY)
        {
            let Ok(entry) = crate::entry_storage::decode_staged(txn, db, &row) else {
                return Ok(admission);
            };
            if entry.proposal.book_id == book_id && entry.proposal.branch_id == Id128::TRUNK {
                proposed.insert(*vid, entry);
            }
        }
    }
    if let Some((vid, entry)) = extra {
        proposed.entry(vid).or_insert_with(|| entry.clone());
    }
    let mut releases = BTreeMap::new();
    for entry in proposed.values() {
        if matches!(entry.proposal.origin, EntryOrigin::Migration { .. }) {
            return Ok(admission);
        }
        if entry.proposal.class == EntryClass::RESOLUTION {
            let Some(target) = entry
                .proposal
                .pending
                .as_ref()
                .and_then(|pending| pending.resolution_of)
            else {
                return Ok(admission);
            };
            if cells.released.contains(&target.vid)
                || releases.insert(target.vid, target.entry_digest).is_some()
            {
                return Ok(admission);
            }
        }
    }
    let mut columns: BTreeMap<(VId, UnitId, bool), [i128; 4]> = BTreeMap::new();
    let mut pending_counts = PendingCounts::new();
    for (target, digest) in &releases {
        admission.targets_read = admission.targets_read.saturating_add(1);
        let original = match entry_at(db, book_id, *target, txn.basis())? {
            Ok(original) => original,
            Err(()) => return Ok(admission),
        };
        // An original born inside this batch has never contributed to the
        // committed summary. It is omitted below, not subtracted from an
        // older hold that happens to use the same account and unit.
        let Some(hold) = original.as_ref().or_else(|| proposed.get(target)) else {
            return Ok(admission);
        };
        if hold.proposal.class != EntryClass::PENDING || hold.entry_digest != *digest {
            return Ok(admission);
        }
        if original.is_some()
            && (!fit_columns(cells, accounts, &mut columns, hold, true)
                || !fold_pending_count(
                    &mut pending_counts,
                    Some(&cells.pending_counts),
                    hold,
                    &cells.calendar,
                    true,
                ))
        {
            return Ok(admission);
        }
    }
    for (vid, entry) in &proposed {
        if entry.proposal.class == EntryClass::PENDING && releases.contains_key(vid) {
            continue;
        }
        if !fit_columns(cells, accounts, &mut columns, entry, false)
            || !fold_pending_count(
                &mut pending_counts,
                Some(&cells.pending_counts),
                entry,
                &cells.calendar,
                false,
            )
        {
            return Ok(admission);
        }
    }
    if pending_count_refusal(
        &cells.pending_counts,
        &pending_counts,
        maximum_pending,
        txn.basis(),
    )
    .is_some()
    {
        return Ok(admission);
    }
    admission.fits = true;
    Ok(admission)
}

/// One proposed contribution to the sparse admission overlay. Removal is
/// used only for an exactly identified, committed Pending target. Native and
/// functional columns obey the same checked bounds as the literal scan.
fn fit_columns(
    cells: &Cells,
    accounts: &BTreeSet<VId>,
    columns: &mut BTreeMap<(VId, UnitId, bool), [i128; 4]>,
    entry: &Entry,
    remove: bool,
) -> bool {
    let pending = entry.proposal.class == EntryClass::PENDING;
    for leg in &entry.proposal.legs {
        if !accounts.contains(&leg.account_ref) {
            continue;
        }
        let column = usize::from(pending) * 2 + usize::from(leg.side == Side::Credit);
        let Ok(legs) = leg_columns(leg, cells.base) else {
            return false;
        };
        for (unit, functional, mantissa) in legs {
            if mantissa < 0 {
                return false;
            }
            let key = (leg.account_ref, unit, functional);
            let cell = columns
                .entry(key)
                .or_insert_with(|| cells.columns.get(&key).copied().unwrap_or_default());
            let next = if remove {
                cell[column].checked_sub(mantissa)
            } else {
                cell[column].checked_add(mantissa)
            };
            let Some(next) = next.filter(|v| (0..=cells.maximum).contains(v)) else {
                return false;
            };
            cell[column] = next;
        }
    }
    true
}

/// Capacity of one live schedule-minting transaction. The owned cells begin
/// at its authoritative basis and advance only for accepted scheduled
/// Reversals. They are never a committed `CapacityHistory` and never carried
/// into another transaction. A failed proof keeps the literal admission path.
#[derive(Default)]
pub(crate) struct ScheduledReversalCapacity {
    initialized: bool,
    at: Option<CommitSeq>,
    marker: Option<MarkerRef>,
    cells: Option<Cells>,
    work: ScheduledCapacityWork,
}

/// Work at the actual summary/proof/fallback/fold calls. These counters do
/// not include substrate staging or the unrelated schedule admission laws.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ScheduledCapacityWork {
    summary_builds: usize,
    summary_checks: usize,
    accepted_folds: usize,
    accepted_legs: usize,
    literal_fallbacks: usize,
}

/// A candidate proved admissible but not yet accepted by the remaining
/// schedule laws or staged in the transaction. Dropping it changes no sums.
#[must_use = "accept only after the scheduled reversal has been staged"]
#[derive(Debug)]
pub(crate) struct ScheduledReversalCapacityAdmission<'entry> {
    entry: &'entry Entry,
    from_summary: bool,
}

impl ScheduledReversalCapacity {
    /// The same admission point as `admit_addition`. `staged` is consumed
    /// only on the literal fallback, never copied or decoded on the fast path.
    pub(crate) fn prepare<'entry, V: asupersync::fs::Vfs + Clone>(
        &mut self,
        txn: &WriteTxn,
        db: &Database<V>,
        ctx: &PurposeContexts,
        staged: impl IntoIterator<Item = VId>,
        vid: VId,
        entry: &'entry Entry,
    ) -> Outcome<ScheduledReversalCapacityAdmission<'entry>> {
        ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
        let accounts = accounts([&entry.proposal]);
        let supported = entry.proposal.class == EntryClass::REVERSAL
            && entry.proposal.branch_id == Id128::TRUNK
            && entry.proposal.pending.is_none()
            && matches!(entry.proposal.origin, EntryOrigin::Schedule { .. });
        if supported && !accounts.is_empty() {
            if !self.initialized {
                // Keep the literal path's account-read precedence. Extra
                // summary observations must never manufacture a refusal.
                for account in &accounts {
                    txn.vertex(db, *account)?;
                }
                self.initialized = true;
                self.work.summary_builds = self.work.summary_builds.saturating_add(1);
                if let Ok(summary) = summarize(db, ctx, entry.proposal.book_id, txn.basis()) {
                    self.at = Some(summary.at);
                    self.marker = summary.marker;
                    self.cells = summary.cells;
                }
            }
            if self.cells.is_some()
                && (self.at != Some(txn.basis())
                    || self.marker.is_none()
                    || crate::rows::marker_at_if_retained(db, txn.basis())? != self.marker)
            {
                // Rebuilding here would omit accepted, uncommitted entries.
                // Stay literal for the rest of this minting transaction.
                self.cells = None;
            }
            if let Some(cells) = &self.cells {
                self.work.summary_checks = self.work.summary_checks.saturating_add(1);
                if fits(
                    txn,
                    db,
                    cells,
                    entry.proposal.book_id,
                    &accounts,
                    &[],
                    Some((vid, entry)),
                    fa_model::limits::MAX_BATCH_ENTRIES,
                )
                .is_ok_and(|admission| admission.fits)
                {
                    return Ok(Ok(ScheduledReversalCapacityAdmission {
                        entry,
                        from_summary: true,
                    }));
                }
            }
        }
        self.work.literal_fallbacks = self.work.literal_fallbacks.saturating_add(1);
        match admit_addition(txn, db, ctx, staged, vid, entry)? {
            Ok(()) => Ok(Ok(ScheduledReversalCapacityAdmission {
                entry,
                from_summary: false,
            })),
            Err(refusal) => Ok(Err(refusal)),
        }
    }

    /// Called only after byte/availability admission and successful native
    /// staging. Reversals add posted columns; the existing fold leaves hold
    /// counts and release bookkeeping untouched. Unsupported accepted effects
    /// disable this shortcut instead of being omitted from later admissions.
    pub(crate) fn accept(&mut self, admission: ScheduledReversalCapacityAdmission<'_>) {
        if admission.from_summary {
            if let Some(cells) = &mut self.cells {
                self.work.accepted_folds = self.work.accepted_folds.saturating_add(1);
                self.work.accepted_legs = self
                    .work
                    .accepted_legs
                    .saturating_add(admission.entry.proposal.legs.len());
                if !cells.fold(admission.entry, false) {
                    self.cells = None;
                }
            }
        } else {
            self.initialized = true;
            self.cells = None;
        }
    }
}

/// [`admit`] for a long-lived book that carries `history` between its own
/// writes: where the carried summary proves the effects fit, admission
/// answers from it; otherwise it scans exactly as [`admit`] does.
pub(crate) fn admit_carried<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    ctx: &PurposeContexts,
    book_id: Id128,
    accounts: &BTreeSet<VId>,
    staged: impl IntoIterator<Item = VId>,
    history: &mut Option<CapacityHistory>,
) -> Outcome<()> {
    let staged: Vec<VId> = staged.into_iter().collect();
    admit_carried_including(txn, db, ctx, book_id, accounts, staged, None, history)
}

/// [`admit_addition`] through a carried summary, as [`admit_carried`].
pub(crate) fn admit_addition_carried<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    ctx: &PurposeContexts,
    vid: VId,
    entry: &Entry,
    history: &mut Option<CapacityHistory>,
) -> Outcome<()> {
    let accounts = accounts([&entry.proposal]);
    admit_carried_including(
        txn,
        db,
        ctx,
        entry.proposal.book_id,
        &accounts,
        Vec::new(),
        Some((vid, entry)),
        history,
    )
}

#[allow(clippy::too_many_arguments)]
fn admit_carried_including<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    ctx: &PurposeContexts,
    book_id: Id128,
    accounts: &BTreeSet<VId>,
    staged: Vec<VId>,
    extra: Option<(VId, &Entry)>,
    history: &mut Option<CapacityHistory>,
) -> Outcome<()> {
    if accounts.is_empty() {
        return Ok(Ok(()));
    }
    let basis = txn.basis();
    let carried = match history.take() {
        Some(previous) => carry(db, ctx, previous, basis)?,
        None => None,
    };
    let mut summary = match carried {
        Some(summary) => summary,
        None => summarize(db, ctx, book_id, basis)?,
    };
    summary.admission = match &summary.cells {
        Some(cells) => fits(
            txn,
            db,
            cells,
            book_id,
            accounts,
            &staged,
            extra,
            fa_model::limits::MAX_BATCH_ENTRIES,
        )?,
        None => SummaryAdmission::default(),
    };
    let fit = summary.admission.fits;
    *history = Some(summary);
    if fit {
        return Ok(Ok(()));
    }
    admit_including(txn, db, ctx, book_id, accounts, staged, extra.as_slice())
}

#[cfg(test)]
#[path = "register_capacity/pending_tests.rs"]
mod pending_tests;

#[cfg(test)]
#[path = "register_capacity/scheduled_tests.rs"]
mod scheduled_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_capacity_cancellation_precedes_any_prefix_observation() {
        let runtime = asupersync::runtime::RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let keys = fgdb::DatabaseKeys::new(
            [0x5a; 32],
            fgdb_types::ids::DatabaseSecurityNamespaceId([0x5b; 32]),
            [0x5c; 32],
        );
        let mut db = runtime
            .block_on(Database::open_memory(&ctx.commit(), keys))
            .unwrap();
        let head = db.frontier().unwrap();
        let txn = db.begin(&ctx.txn()).unwrap();
        root.cancel_fast(asupersync::types::CancelKind::User);
        let accounts = BTreeSet::from([VId(1)]);
        // This database deliberately has no Book. Observing its prefix
        // before cancellation would produce Corrupt instead of Interrupted.
        let result = admit(
            &txn,
            &db,
            &ctx,
            Id128([1; 16]),
            &accounts,
            std::iter::empty(),
        );
        assert!(
            matches!(result, Err(KernelError::Txn(WriteTxnError::Interrupted(_)))),
            "{result:?}"
        );
        txn.abort();
        assert_eq!(db.frontier().unwrap(), head);
    }

    #[test]
    fn carry_invalidates_summary_when_fragment_vertex_is_mutated() {
        use fa_model::symbols::relation;
        use fgdb::WriteBatch;

        let (runtime, root, mut db, book, _, _, _, _) =
            crate::batch::tests::setup_batch_test_book();
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let frag_entry = VId(9001);
        let frag_mig = VId(9002);
        let unrelated = VId(9003);

        let mut setup = WriteBatch::new(relation::IN_BOOK);
        setup.create_vertex(frag_entry, vec![label::ENTRY_FRAGMENT], vec![]);
        setup.create_vertex(frag_mig, vec![label::MIGRATION_RUN_FRAGMENT], vec![]);
        setup.create_vertex(unrelated, vec![label::ACCOUNT], vec![]);
        let at0 = runtime.block_on(db.write(&ctx.commit(), setup)).unwrap();

        let summary0 = summarize(&db, &ctx, book.book_id, at0).unwrap();
        assert!(summary0.summarized());

        // Positive control: mutating an unrelated vertex keeps the summary valid.
        let mut ok_mutation = WriteBatch::new(relation::IN_BOOK);
        ok_mutation.set_vertex_property(
            unrelated,
            property::FA_PAYLOAD,
            Some(crate::rows::scalar_bytes("unrelated", vec![1]).unwrap()),
        );
        let at1 = runtime
            .block_on(db.write(&ctx.commit(), ok_mutation))
            .unwrap();
        let carried1 = carry(&db, &ctx, summary0, at1).unwrap().unwrap();
        assert!(carried1.summarized());

        // Negative: mutating an ENTRY_FRAGMENT vertex must invalidate the summary.
        let mut entry_frag_mutation = WriteBatch::new(relation::IN_BOOK);
        entry_frag_mutation.set_vertex_property(
            frag_entry,
            property::FA_PAYLOAD,
            Some(crate::rows::scalar_bytes("tamper", vec![2]).unwrap()),
        );
        let at2 = runtime
            .block_on(db.write(&ctx.commit(), entry_frag_mutation))
            .unwrap();
        let carried2 = carry(&db, &ctx, carried1, at2).unwrap().unwrap();
        assert!(
            !carried2.summarized(),
            "mutating an ENTRY_FRAGMENT must invalidate carried capacity history"
        );

        // Negative: mutating a MIGRATION_RUN_FRAGMENT vertex must also invalidate it.
        let summary2 = summarize(&db, &ctx, book.book_id, at2).unwrap();
        assert!(summary2.summarized());
        let mut mig_frag_mutation = WriteBatch::new(relation::IN_BOOK);
        mig_frag_mutation.set_vertex_property(
            frag_mig,
            property::FA_PAYLOAD,
            Some(crate::rows::scalar_bytes("tamper-mig", vec![3]).unwrap()),
        );
        let at3 = runtime
            .block_on(db.write(&ctx.commit(), mig_frag_mutation))
            .unwrap();
        let carried3 = carry(&db, &ctx, summary2, at3).unwrap().unwrap();
        assert!(
            !carried3.summarized(),
            "mutating a MIGRATION_RUN_FRAGMENT must invalidate carried capacity history"
        );
    }

    #[test]
    fn absorb_rejects_summary_when_earlier_pending_target_is_undecodable() {
        use fa_model::{ControlPayload, Disposition, EntryRef, Pending};

        let (_, _, _, book, usd, cash, rent, evidence) =
            crate::batch::tests::setup_batch_test_book();
        let mut proposal = crate::batch::tests::make_entry_intent(
            &book,
            usd,
            cash,
            rent,
            &evidence,
            1,
            b"res-undecodable-target",
        )
        .proposal()
        .clone();
        proposal.class = EntryClass::RESOLUTION;
        proposal.legs.clear();
        proposal.unit_totals.clear();
        proposal.control = Some(ControlPayload::ReservationRelease);
        proposal.pending = Some(Pending {
            timeout_ns: None,
            resolution_of: Some(EntryRef {
                vid: VId(42),
                entry_digest: [0xaa; 32],
            }),
            disposition: Some(Disposition::Voids),
        });
        let resolution = proposal.seal(Vec::new(), None).unwrap();
        let entries = vec![(VId(99), resolution)];

        let make_cells = || Cells {
            book_id: book.book_id,
            base: usd,
            calendar: book.calendar.clone(),
            maximum: maximum().unwrap(),
            columns: BTreeMap::new(),
            pending_counts: PendingCounts::new(),
            released: BTreeSet::new(),
            migration_runs: BTreeMap::new(),
            migration_accounts: BTreeMap::new(),
        };

        let mut bad_cells = make_cells();
        assert!(
            !bad_cells.absorb(&entries, |_| Ok(Err(()))).unwrap(),
            "undecodable prior Pending target must force fallback instead of silent ignore"
        );

        let mut ok_cells = make_cells();
        assert!(
            ok_cells.absorb(&entries, |_| Ok(Ok(None))).unwrap(),
            "positive control: genuinely absent prior target succeeds"
        );
    }

    #[test]
    fn register_capacity_summarize_and_carry_survive_reopened_retired_delta_window() {
        let runtime = asupersync::runtime::RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let vfs = fgdb::MemVfs::new().expect("mem vfs");
        let keys = fgdb::DatabaseKeys::new(
            [0x71; 32],
            fgdb_types::ids::DatabaseSecurityNamespaceId([0x72; 32]),
            [0x73; 32],
        );
        let mut db = runtime
            .block_on(Database::create_with_vfs(
                &ctx.commit(),
                vfs.clone(),
                vfs.database_dir(),
                keys.clone(),
            ))
            .expect("create db");
        let units = fa_money::UnitRegistry::with_defaults();
        let usd = units.lookup("USD").expect("USD");
        let calendar = fa_time::FiscalCalendar::monthly("cal", 1, 1).expect("cal");
        let book_id = Id128([0x74; 16]);
        let spec = crate::genesis::BookSpec {
            book_id,
            name: "Capacity Reopen Test".into(),
            base_unit: usd,
            calendar,
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        };
        let symbols = fa_model::SymbolTable::compiled();
        runtime
            .block_on(crate::create_book(&mut db, &ctx, &spec, &units, &symbols))
            .expect("create book");
        let at = db.frontier().expect("frontier");

        let warm = summarize(&db, &ctx, book_id, at).expect("warm summarize");
        assert!(warm.summarized());
        assert!(warm.marker.is_some());

        drop(db);
        let reopened = runtime
            .block_on(Database::open_with_vfs(
                &ctx.commit(),
                vfs.clone(),
                vfs.database_dir(),
                keys,
            ))
            .expect("reopen db");
        assert!(matches!(
            crate::rows::marker_at(&reopened, at),
            Err(KernelError::Read(
                fgdb::ReadError::DeltaCursorRetired { .. }
            ))
        ));

        // Carry falls back cleanly to Ok(None); fresh summarize succeeds via snapshot reads.
        assert!(
            carry(&reopened, &ctx, warm, at)
                .expect("retired carry must fall back cleanly")
                .is_none()
        );
        let reopened_summary =
            summarize(&reopened, &ctx, book_id, at).expect("reopened summarize must succeed");
        assert!(reopened_summary.summarized());
        assert!(reopened_summary.marker.is_none());

        // Planted negative control: marker_at_if_retained still propagates genuine
        // non-retired read errors (BeyondFrontier when `at - 1 > frontier`).
        assert_eq!(
            crate::rows::marker_at_if_retained(&reopened, CommitSeq(at.0 + 1))
                .expect("delta_since(frontier) is an empty stream"),
            None
        );
        let future = CommitSeq(at.0 + 2);
        let future_err = crate::rows::marker_at_if_retained(&reopened, future)
            .expect_err("beyond-frontier sequence must not be swallowed as None");
        assert!(
            matches!(
                future_err,
                KernelError::Read(fgdb::ReadError::BeyondFrontier { .. })
            ),
            "expected BeyondFrontier, got {future_err:?}"
        );
    }
}
