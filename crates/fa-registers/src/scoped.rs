//! Account-subtree period-activity fold (plan §14.2, FA-INV-10.whole-entry,
//! bead fa-0x0.1).
//!
//! Projects the authorized account reach before loading any leg or entry
//! payload:
//! 1. Walks `CHILD_OF` strictly downward from the capability's `accounts` roots
//!    at the admitted recorded prefix `known_at`, point-reading only vertices
//!    inside the authorized subtree (zero out-of-scope account reads).
//! 2. Walks `POSTS_TO` strictly from the resolved subtree posting leaves to
//!    discover only legs touching visible accounts, pre-filters by the selected
//!    periods' civil date envelope, and follows `HAS_LEG` only for candidate
//!    legs — zero unrelated entry payloads are ever loaded or decoded.
//! 3. Verifies every touched entry's authoritative payload (`FA-INV-04`),
//!    migration visibility, pending-hold resolution (via point read of
//!    `resolution_vid`), exact period membership, and leg-mirror consistency
//!    (`FA-INV-16`).
//! 4. Folds only visible account legs into exact per-unit amounts, while
//!    keeping partially visible (mixed-scope) entries unobservable without
//!    explicit `partial_view` authority.

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::KernelError;
use fa_journal::genesis::BookContext;
use fa_journal::rows::{AccountRow, bytes, int, prop, resolution_vid};
use fa_model::symbols::{label, property, relation};
use fa_model::{AccountType, EntryClass, Id128, Writer, account_vid, domain_digest};
use fa_money::Side;
use fa_time::DateDay;
use fgdb::Database;
use fgdb_types::{CanonicalDecimal, CanonicalScalar, CommitSeq, QueryCx, VId};

use crate::{
    RegisterCapacity, RegisterError, TbRow, TrialBalance, capacity_add, entry_from_row,
    entry_period, period_at, report_checkpoint, resolve_known_at,
};

/// Domain separator committing the resolved account subtree at `(book, known_at, chart_epoch)`.
pub const SUBTREE_COMMITMENT_DOMAIN: &[u8] = b"fa:scoped-account-subtree:v1";

/// Actual substrate reads performed while resolving and folding a scoped
/// period-activity request. Used by tests and callers to prove that unrelated
/// accounts and entries are never loaded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScopedReadWork {
    pub subtree_accounts_read: usize,
    pub legs_read: usize,
    pub entries_decoded: usize,
    /// Number of mixed-scope entries whose visible legs contributed to the
    /// fold. Internal diagnostic only — never serialized into public report
    /// output or certificates under ordinary `Read`.
    pub partially_visible_entries_folded: usize,
}

/// The authorized account subtree resolved at `(known_at, chart_epoch)`
/// strictly by walking `CHILD_OF` downward from `roots`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAccountSubtree {
    pub book_id: Id128,
    pub known_at: CommitSeq,
    /// Latest creation sequence among the resolved subtree accounts at
    /// `known_at` (`CommitSeq(0)` when the subtree has no accounts yet).
    pub chart_epoch: CommitSeq,
    /// Sorted, deduplicated account root codes from the capability's caveat.
    pub roots: Vec<String>,
    /// All resolved account VIDs in the subtree (both summary and leaf accounts).
    pub members: BTreeSet<VId>,
    /// All resolved accounts in the subtree at `known_at` (including summary
    /// accounts promoted from leaves that may retain historical postings).
    pub accounts: BTreeMap<VId, AccountRow>,
    /// Posting leaf accounts (`is_leaf == true`) in the subtree at `known_at`.
    pub leaves: BTreeMap<VId, AccountRow>,
    /// Canonical commitment binding `book_id`, `known_at`, `chart_epoch`,
    /// `roots`, and every resolved account `(vid, code, name, type, is_leaf, created_at)`.
    pub subtree_digest: [u8; 32],
}

impl ResolvedAccountSubtree {
    /// Sorted list of all resolved account VIDs in the subtree (including
    /// summary accounts promoted from leaves).
    #[must_use]
    pub fn account_vids(&self) -> Vec<VId> {
        self.accounts.keys().copied().collect()
    }

    /// Sorted list of currently posting leaf account VIDs.
    #[must_use]
    pub fn leaf_vids(&self) -> Vec<VId> {
        self.leaves.keys().copied().collect()
    }

    /// Sorted set of currently posting leaf account codes.
    #[must_use]
    pub fn leaf_codes(&self) -> BTreeSet<String> {
        self.leaves.values().map(|a| a.code.clone()).collect()
    }
}

/// One visible leg of an observable entry under whole-entry visibility.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedVisibleLeg {
    pub ordinal: u16,
    pub account: VId,
    pub account_code: String,
    pub side: Side,
    pub unit_id: u32,
    pub mantissa: i128,
}

/// One entry observable under the caller's visibility authority (plan §14.2,
/// `FA-INV-10.whole-entry`).
///
/// A mixed-scope entry (one with any leg outside the authorized account
/// subtree) appears here ONLY when `allow_partial_view == true`, and even then
/// carries ONLY its in-scope `visible_legs` (never sibling accounts).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedEntryObservation {
    pub entry: VId,
    pub entry_digest: [u8; 32],
    pub recorded_at: CommitSeq,
    pub effective_date: DateDay,
    pub pending: bool,
    pub partially_visible: bool,
    pub visible_legs: Vec<ScopedVisibleLeg>,
}

/// Complete output of an account-subtree period-activity fold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedPeriodActivity {
    pub subtree: ResolvedAccountSubtree,
    pub trial_balance: TrialBalance,
    pub partial_view: bool,
    pub observable_entries: Vec<ScopedEntryObservation>,
    pub work: ScopedReadWork,
}

/// Resolve the allowed account subtree at `known_at` by walking `CHILD_OF`
/// strictly downward from `roots`. Never reads or scans any account vertex
/// outside the subtree.
pub fn resolve_account_subtree_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    book: &BookContext,
    roots: &[String],
    known_at: CommitSeq,
    work: &mut ScopedReadWork,
) -> Result<ResolvedAccountSubtree, RegisterError> {
    report_checkpoint(cx)?;
    let known_at = resolve_known_at(db, Some(known_at))?;
    if roots.is_empty() {
        return Err(RegisterError::InvalidSelection(
            "account-subtree scope requires at least one root account code".into(),
        ));
    }
    let mut canonical_roots: Vec<String> = roots.to_vec();
    canonical_roots.sort();
    canonical_roots.dedup();
    if canonical_roots.iter().any(String::is_empty) {
        return Err(RegisterError::InvalidSelection(
            "account-subtree root codes must be non-empty".into(),
        ));
    }

    let mut visited = BTreeSet::new();
    let mut members = BTreeSet::new();
    let mut accounts = BTreeMap::new();
    let mut pending: Vec<VId> = canonical_roots
        .iter()
        .map(|code| account_vid(book.book_id, code))
        .collect();
    let mut leaves = BTreeMap::new();
    let mut chart_epoch = CommitSeq(0);

    while let Some(vid) = pending.pop() {
        report_checkpoint(cx)?;
        if !visited.insert(vid) {
            continue;
        }
        let Some(row) = db.vertex_at(vid, known_at)? else {
            continue;
        };
        work.subtree_accounts_read = work.subtree_accounts_read.saturating_add(1);
        if !row.labels.contains(&label::ACCOUNT) {
            continue;
        }
        let account = AccountRow::decode(&row)?;
        members.insert(vid);
        if row.created_at > chart_epoch {
            chart_epoch = row.created_at;
        }
        if account.is_leaf {
            leaves.insert(vid, account.clone());
        }
        accounts.insert(vid, account);
        let children = db.in_neighbours_at(vid, relation::CHILD_OF, known_at)?;
        pending.extend(children);
    }

    let subtree_digest = compute_subtree_digest(
        book.book_id,
        known_at,
        chart_epoch,
        &canonical_roots,
        &accounts,
    )?;

    Ok(ResolvedAccountSubtree {
        book_id: book.book_id,
        known_at,
        chart_epoch,
        roots: canonical_roots,
        members,
        accounts,
        leaves,
        subtree_digest,
    })
}

fn compute_subtree_digest(
    book_id: Id128,
    known_at: CommitSeq,
    chart_epoch: CommitSeq,
    roots: &[String],
    accounts: &BTreeMap<VId, AccountRow>,
) -> Result<[u8; 32], RegisterError> {
    let mut w = Writer::new();
    w.fixed(&book_id.0)
        .u64(known_at.0)
        .u64(chart_epoch.0)
        .list(roots, |w, code| {
            w.str(code);
        });
    let account_list: Vec<(&VId, &AccountRow)> = accounts.iter().collect();
    w.list(&account_list, |w, (vid, row)| {
        w.u128(vid.0)
            .str(&row.code)
            .str(&row.name)
            .u8(row.account_type)
            .bool(row.is_leaf)
            .u64(row.created_at.0);
    });
    let bytes = w
        .finish()
        .map_err(|e| KernelError::Corrupt(format!("encode account subtree commitment: {e}")))?;
    Ok(domain_digest(SUBTREE_COMMITMENT_DOMAIN, &[&bytes]))
}

/// Decode exact mantissa from a `Leg` vertex's `AMOUNT` / `AMOUNT_BYTES` mirror
/// so we can cross-check the projection against the authoritative payload leg.
fn leg_mirror_mantissa(
    row: &fgdb::VertexRow,
    unit_id: u32,
    book: &BookContext,
) -> Result<i128, KernelError> {
    match (
        prop(row, property::AMOUNT),
        prop(row, property::AMOUNT_BYTES),
    ) {
        (None | Some(CanonicalScalar::Null), Some(CanonicalScalar::Bytes(raw))) => {
            let exact: [u8; 16] = raw
                .as_slice()
                .try_into()
                .map_err(|_| KernelError::Corrupt("leg amount_bytes is not 16 bytes".into()))?;
            Ok(i128::from_le_bytes(exact))
        }
        (Some(CanonicalScalar::Decimal(decimal)), None | Some(CanonicalScalar::Null)) => {
            let unit = book.units.get(fa_money::UnitId(unit_id)).ok_or_else(|| {
                KernelError::Corrupt(format!("leg references unknown unit {unit_id}"))
            })?;
            let shift = CanonicalDecimal::scale()
                .checked_sub(u32::from(unit.scale))
                .ok_or_else(|| {
                    KernelError::Corrupt("high-scale leg missing amount_bytes mirror".into())
                })?;
            let divisor = 10_i128
                .checked_pow(shift)
                .ok_or_else(|| KernelError::Corrupt("unit scale divisor overflow".into()))?;
            let scaled = decimal.coefficient();
            if scaled.checked_rem(divisor) != Some(0) {
                return Err(KernelError::Corrupt(
                    "leg amount mirror has sub-unit fractional residue".into(),
                ));
            }
            scaled
                .checked_div(divisor)
                .ok_or_else(|| KernelError::Corrupt("leg amount mirror division overflow".into()))
        }
        (amount, bytes) => Err(KernelError::Corrupt(format!(
            "leg amount mirror invalid: amount={amount:?}, amount_bytes={bytes:?}"
        ))),
    }
}

/// Fold exact per-unit period activity strictly over `subtree`'s posting leaves
/// at `known_at`, loading ONLY legs and entries that touch `subtree.leaves`
/// inside the selected periods' civil date envelope.
pub fn scoped_period_activity<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    book: &BookContext,
    periods: &[String],
    subtree: &ResolvedAccountSubtree,
    allow_partial_view: bool,
) -> Result<ScopedPeriodActivity, RegisterError> {
    report_checkpoint(cx)?;
    if subtree.book_id != book.book_id {
        return Err(RegisterError::InvalidSelection(
            "resolved account subtree belongs to a different book".into(),
        ));
    }
    if periods.is_empty() {
        return Err(RegisterError::InvalidSelection(
            "select at least one period".into(),
        ));
    }
    let known_at = resolve_known_at(db, Some(subtree.known_at))?;
    let unique_periods: BTreeSet<String> = periods.iter().cloned().collect();
    let mut selected_periods = Vec::with_capacity(unique_periods.len());
    let mut period_ranges = Vec::with_capacity(unique_periods.len());
    for code in unique_periods {
        let row = period_at(db, book, &code, known_at)?;
        period_ranges.push((row.start, row.end));
        selected_periods.push(code);
    }

    let mut work = ScopedReadWork {
        subtree_accounts_read: subtree.accounts.len(),
        ..ScopedReadWork::default()
    };

    // Discover ONLY legs that post to visible subtree accounts (including
    // summary accounts promoted from leaves that retain historical postings),
    // pre-filtering by the selected periods' civil date ranges before touching
    // any Entry.
    #[derive(Clone, Copy)]
    struct DiscoveredLeg {
        ordinal: u16,
        account: VId,
        side: Side,
        unit_id: u32,
        mantissa: i128,
        effective_day: DateDay,
    }
    let mut candidates: BTreeMap<VId, Vec<DiscoveredLeg>> = BTreeMap::new();

    for &account_vid in subtree.accounts.keys() {
        report_checkpoint(cx)?;
        let leg_vids = db.in_neighbours_at(account_vid, relation::POSTS_TO, known_at)?;
        for lvid in leg_vids {
            report_checkpoint(cx)?;
            let Some(leg_row) = db.vertex_at(lvid, known_at)? else {
                return Err(KernelError::Corrupt(format!(
                    "POSTS_TO references missing leg {:032x} at sequence {}",
                    lvid.0, known_at.0
                ))
                .into());
            };
            work.legs_read = work.legs_read.saturating_add(1);
            if !leg_row.labels.contains(&label::LEG) {
                return Err(KernelError::Corrupt(format!(
                    "POSTS_TO source {:032x} is not a Leg vertex",
                    lvid.0
                ))
                .into());
            }
            let day_raw = int(&leg_row, property::FA_EFFECTIVE_DAY, "leg effective day")?;
            let effective_day =
                DateDay(i32::try_from(day_raw).map_err(|_| {
                    KernelError::Corrupt("leg effective day out of i32 range".into())
                })?);
            if !period_ranges
                .iter()
                .any(|&(start, end)| effective_day >= start && effective_day < end)
            {
                continue;
            }
            let raw_acc = bytes(&leg_row, property::ACCOUNT_REF, "leg account_ref")?;
            let acc_bytes: [u8; 16] = raw_acc
                .as_slice()
                .try_into()
                .map_err(|_| KernelError::Corrupt("leg account_ref is not 16 bytes".into()))?;
            let account = VId(u128::from_le_bytes(acc_bytes));
            if account != account_vid {
                return Err(KernelError::Corrupt(format!(
                    "leg {:032x} POSTS_TO {:032x} disagrees with account_ref {:032x}",
                    lvid.0, account_vid.0, account.0
                ))
                .into());
            }
            let side = match int(&leg_row, property::SIDE, "leg side")? {
                0 => Side::Debit,
                1 => Side::Credit,
                other => {
                    return Err(
                        KernelError::Corrupt(format!("leg side mirror invalid: {other}")).into(),
                    );
                }
            };
            let unit_id = u32::try_from(int(&leg_row, property::UNIT_ID, "leg unit_id")?)
                .map_err(|_| KernelError::Corrupt("leg unit_id out of u32 range".into()))?;
            let ordinal = u16::try_from(int(&leg_row, property::ORDINAL, "leg ordinal")?)
                .map_err(|_| KernelError::Corrupt("leg ordinal out of u16 range".into()))?;
            let mantissa = leg_mirror_mantissa(&leg_row, unit_id, book)?;

            let owners = db.in_neighbours_at(lvid, relation::HAS_LEG, known_at)?;
            let [entry_vid] = owners.as_slice() else {
                return Err(KernelError::Corrupt(format!(
                    "leg {:032x} must have exactly one HAS_LEG owner, found {}",
                    lvid.0,
                    owners.len()
                ))
                .into());
            };
            candidates
                .entry(*entry_vid)
                .or_default()
                .push(DiscoveredLeg {
                    ordinal,
                    account,
                    side,
                    unit_id,
                    mantissa,
                    effective_day,
                });
        }
    }

    // Load ONLY candidate entries touching the authorized subtree within the
    // selected periods' date range.
    let mut migration_runs = BTreeMap::new();
    let mut sums: BTreeMap<(VId, u32), [i128; 4]> = BTreeMap::new();
    let mut observable_entries = Vec::new();

    for (entry_vid, discovered_legs) in candidates {
        report_checkpoint(cx)?;
        let Some(row) = db.vertex_at(entry_vid, known_at)? else {
            return Err(KernelError::Corrupt(format!(
                "HAS_LEG owner {:032x} missing at sequence {}",
                entry_vid.0, known_at.0
            ))
            .into());
        };
        work.entries_decoded = work.entries_decoded.saturating_add(1);
        let Some(entry) = entry_from_row(db, &row, book, known_at)? else {
            return Err(KernelError::Corrupt(format!(
                "HAS_LEG owner {:032x} is not a valid Entry vertex",
                entry_vid.0
            ))
            .into());
        };
        if !fa_journal::migration::visible_at(db, &entry, known_at, &mut migration_runs)? {
            continue;
        }
        if entry.proposal.legs.is_empty()
            || (entry.proposal.class == EntryClass::RESOLUTION
                && !matches!(
                    entry
                        .proposal
                        .pending
                        .as_ref()
                        .and_then(|pending| pending.disposition.as_ref()),
                    Some(fa_model::Disposition::Posts { .. })
                ))
        {
            return Err(KernelError::Corrupt(format!(
                "POSTS_TO leg points to non-posting entry {:032x}",
                entry_vid.0
            ))
            .into());
        }
        let pending = entry.proposal.class == EntryClass::PENDING;
        if pending {
            let res_vid = resolution_vid(entry_vid);
            if let Some(res_row) = db.vertex_at(res_vid, known_at)? {
                let Some(resolution) = entry_from_row(db, &res_row, book, known_at)? else {
                    return Err(KernelError::Corrupt(
                        "pending resolution vertex is not an Entry".into(),
                    )
                    .into());
                };
                if fa_journal::migration::visible_at(
                    db,
                    &resolution,
                    known_at,
                    &mut migration_runs,
                )? {
                    let target = resolution
                        .proposal
                        .pending
                        .as_ref()
                        .and_then(|p| p.resolution_of)
                        .ok_or_else(|| {
                            KernelError::Corrupt("resolution has no pending target".into())
                        })?;
                    if resolution.proposal.class != EntryClass::RESOLUTION
                        || target.vid != entry_vid
                        || target.entry_digest != entry.entry_digest
                        || row.created_at > res_row.created_at
                    {
                        return Err(KernelError::Corrupt(
                            "invalid pending resolution target".into(),
                        )
                        .into());
                    }
                    continue;
                }
            }
        }
        if selected_periods
            .binary_search(&entry_period(book, &entry)?)
            .is_err()
        {
            continue;
        }

        // Cross-check discovered leg mirrors against the authoritative payload
        // legs (`FA-INV-04`, `FA-INV-16`).
        let mut discovered_by_ordinal: BTreeMap<u16, DiscoveredLeg> = BTreeMap::new();
        for leg in discovered_legs {
            if discovered_by_ordinal.insert(leg.ordinal, leg).is_some() {
                return Err(KernelError::Corrupt(format!(
                    "duplicate leg mirror ordinal {} for entry {:032x}",
                    leg.ordinal, entry_vid.0
                ))
                .into());
            }
        }

        let mut visible_legs = Vec::new();
        let mut has_hidden_leg = false;
        for (idx, leg) in entry.proposal.legs.iter().enumerate() {
            let ordinal = u16::try_from(idx)
                .map_err(|_| KernelError::Corrupt("entry leg ordinal exceeds u16".into()))?;
            let Some(account_row) = subtree.accounts.get(&leg.account_ref) else {
                has_hidden_leg = true;
                continue;
            };
            let Some(mirror) = discovered_by_ordinal.remove(&ordinal) else {
                return Err(KernelError::Corrupt(format!(
                    "missing POSTS_TO projection for entry {:032x} leg {ordinal}",
                    entry_vid.0
                ))
                .into());
            };
            if mirror.account != leg.account_ref
                || mirror.side != leg.side
                || mirror.unit_id != leg.amount.unit.0
                || mirror.mantissa != leg.amount.mantissa
                || mirror.effective_day != entry.proposal.effective_date
            {
                return Err(KernelError::Corrupt(format!(
                    "leg mirror mismatch against authoritative payload on entry {:032x} leg {ordinal}",
                    entry_vid.0
                ))
                .into());
            }

            let cell = sums
                .entry((leg.account_ref, leg.amount.unit.0))
                .or_insert([0; 4]);
            let column = match (pending, leg.side) {
                (false, Side::Debit) => 0,
                (false, Side::Credit) => 1,
                (true, Side::Debit) => 2,
                (true, Side::Credit) => 3,
            };
            let slot = &mut cell[column];
            capacity_add(slot, leg.amount.mantissa, |accumulated| RegisterCapacity {
                account: leg.account_ref,
                unit_id: leg.amount.unit.0,
                functional: false,
                pending,
                side: leg.side,
                periods: selected_periods.clone(),
                effective_through: None,
                by_entity: false,
                entity: None,
                source: entry.entry_ref(entry_vid),
                recorded_at: row.created_at,
                known_at,
                accumulated,
                incoming: leg.amount.mantissa,
            })?;

            visible_legs.push(ScopedVisibleLeg {
                ordinal,
                account: leg.account_ref,
                account_code: account_row.code.clone(),
                side: leg.side,
                unit_id: leg.amount.unit.0,
                mantissa: leg.amount.mantissa,
            });
        }
        if !discovered_by_ordinal.is_empty() {
            return Err(KernelError::Corrupt(format!(
                "extra leg projection on entry {:032x} not present in payload",
                entry_vid.0
            ))
            .into());
        }

        if has_hidden_leg {
            work.partially_visible_entries_folded =
                work.partially_visible_entries_folded.saturating_add(1);
            if allow_partial_view {
                observable_entries.push(ScopedEntryObservation {
                    entry: entry_vid,
                    entry_digest: entry.entry_digest,
                    recorded_at: row.created_at,
                    effective_date: entry.proposal.effective_date,
                    pending,
                    partially_visible: true,
                    visible_legs,
                });
            }
        } else {
            observable_entries.push(ScopedEntryObservation {
                entry: entry_vid,
                entry_digest: entry.entry_digest,
                recorded_at: row.created_at,
                effective_date: entry.proposal.effective_date,
                pending,
                partially_visible: false,
                visible_legs,
            });
        }
    }

    observable_entries.sort_by_key(|obs| (obs.recorded_at, obs.entry.0));

    // Materialize `TrialBalance` directly from the resolved subtree accounts —
    // zero extra account lookups and guaranteed zero out-of-scope accounts.
    let mut rows = Vec::with_capacity(sums.len());
    let mut unit_totals: BTreeMap<u32, (i128, i128)> = BTreeMap::new();
    let mut pending_unit_totals: BTreeMap<u32, (i128, i128)> = BTreeMap::new();
    for ((account, unit_id), [debits, credits, debits_pending, credits_pending]) in sums {
        let a = subtree.accounts.get(&account).ok_or_else(|| {
            KernelError::Corrupt(format!(
                "scoped fold accumulated account {:032x} outside resolved subtree",
                account.0
            ))
        })?;
        let account_type = AccountType(a.account_type);
        if !account_type.is_memo() {
            let t = unit_totals.entry(unit_id).or_insert((0, 0));
            t.0 = t.0.checked_add(debits).ok_or(RegisterError::Overflow)?;
            t.1 = t.1.checked_add(credits).ok_or(RegisterError::Overflow)?;
            let p = pending_unit_totals.entry(unit_id).or_insert((0, 0));
            p.0 =
                p.0.checked_add(debits_pending)
                    .ok_or(RegisterError::Overflow)?;
            p.1 =
                p.1.checked_add(credits_pending)
                    .ok_or(RegisterError::Overflow)?;
        }
        rows.push(TbRow {
            account,
            code: a.code.clone(),
            name: a.name.clone(),
            account_type,
            unit_id,
            debits,
            credits,
            debits_pending,
            credits_pending,
        });
    }
    rows.sort_by(|a, b| a.code.cmp(&b.code).then(a.unit_id.cmp(&b.unit_id)));

    let trial_balance = TrialBalance {
        periods: selected_periods,
        known_at,
        effective_through: None,
        activity: true,
        rows,
        unit_totals,
        pending_unit_totals,
    };

    Ok(ScopedPeriodActivity {
        subtree: subtree.clone(),
        trial_balance,
        partial_view: allow_partial_view,
        observable_entries,
        work,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_journal::{AccountSpec, BookSpec, Capability, UnitPolicy, create_book, create_periods, install_chart};
    use fa_model::{Erasable, SealKey, SymbolTable};
    use fa_money::UnitRegistry;
    use fa_time::FiscalCalendar;
    use fgdb::DatabaseKeys;
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    #[test]
    fn scoped_reads_validate_known_at_frontier_and_subtree_book_identity() {
        let runtime = RuntimeBuilder::new().build().expect("runtime");
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let keys = DatabaseKeys::new(
            [0x5a; 32],
            DatabaseSecurityNamespaceId([0x5b; 32]),
            [0x5c; 32],
        );
        let mut db = runtime
            .block_on(async { Database::open_memory(&ctx.commit(), keys).await })
            .expect("open");
        let units = UnitRegistry::with_defaults();
        let usd = units.lookup("USD").unwrap();
        let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
        let book_id = Id128([0x41; 16]);
        let spec = BookSpec {
            book_id,
            name: "Scoped Co".into(),
            base_unit: usd,
            calendar: calendar.clone(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        };
        let symbols = SymbolTable::compiled();
        runtime
            .block_on(async { create_book(&mut db, &ctx, &spec, &units, &symbols).await })
            .expect("create_book");
        let book = BookContext {
            book_id,
            calendar,
            units,
            seal_key: SealKey([0x12; 32]),
            symbols,
        };
        let chart = vec![AccountSpec {
            code: "1000".into(),
            name: "Cash".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        }];
        let cap = Capability::embedded(VId(1), &["schema_change"]).unwrap();
        runtime
            .block_on(async {
                install_chart(
                    &mut db,
                    &ctx,
                    &book,
                    &chart,
                    VId(1),
                    DateDay::from_ymd(2026, 1, 1).unwrap(),
                    b"scoped-chart",
                    Erasable::seal(&"chart".to_string(), None, &book.seal_key, [1; 32], [2; 24]),
                    &cap,
                )
                .await
            })
            .expect("kernel")
            .expect("chart");
        let (_, periods) = runtime
            .block_on(async {
                create_periods(
                    &mut db,
                    &ctx,
                    &book,
                    2026,
                    VId(1),
                    Erasable::seal(
                        &"periods".to_string(),
                        None,
                        &book.seal_key,
                        [3; 32],
                        [4; 24],
                    ),
                    &cap,
                )
                .await
            })
            .expect("kernel")
            .expect("periods");
        let period = periods[0].code.clone();
        let head = db.frontier().unwrap();
        let beyond = CommitSeq(head.0 + 1);

        // Positive control: frontier known_at and matching book succeed.
        let mut work = ScopedReadWork::default();
        let subtree = resolve_account_subtree_at(
            &db,
            None,
            &book,
            &["1000".to_string()],
            head,
            &mut work,
        )
        .expect("frontier subtree resolves");
        let activity = scoped_period_activity(
            &db,
            None,
            &book,
            std::slice::from_ref(&period),
            &subtree,
            false,
        )
        .expect("matching book and frontier succeed");
        assert_eq!(activity.trial_balance.known_at, head);

        // Negative: future known_at rejected by resolve_account_subtree_at.
        let err = resolve_account_subtree_at(
            &db,
            None,
            &book,
            &["1000".to_string()],
            beyond,
            &mut ScopedReadWork::default(),
        )
        .expect_err("future known_at must be rejected");
        assert!(matches!(err, RegisterError::InvalidSelection(_)), "{err:?}");

        // Negative: cross-book subtree rejected by scoped_period_activity.
        let mut wrong_book = subtree.clone();
        wrong_book.book_id = Id128([0x99; 16]);
        let err = scoped_period_activity(
            &db,
            None,
            &book,
            std::slice::from_ref(&period),
            &wrong_book,
            false,
        )
        .expect_err("cross-book subtree must be rejected");
        assert!(matches!(err, RegisterError::InvalidSelection(_)), "{err:?}");

        // Negative: future known_at in subtree rejected by scoped_period_activity.
        let mut future_subtree = subtree;
        future_subtree.known_at = beyond;
        let err = scoped_period_activity(&db, None, &book, &[period], &future_subtree, false)
            .expect_err("future subtree known_at must be rejected");
        assert!(matches!(err, RegisterError::InvalidSelection(_)), "{err:?}");
    }
}
