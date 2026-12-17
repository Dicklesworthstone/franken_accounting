//! Derived DBSP / Abelian Z-set bitemporal projection index (bead `fa-r8zg.8`,
//! `FA-INV-04`, plan §11.4, §17).
//!
//! Eliminates O(N) full-book scans for Lantern forensic projections and
//! historical `CONTROLS`/`OWNS`/`RELATED_TO` queries by maintaining an exact
//! finite-support Abelian group `Z[ProjectionKey]` (`i128` weights, zero floats)
//! incrementally via FrankenGraphDB's `delta_since` cursor, indexed by
//! `(book_id, branch_id, effective_date, kind)` with Fenwick-tree (Binary
//! Indexed Tree) prefix checkpoints over `CommitSeq` chunks.
//!
//! **Constitutional invariants:**
//! - Derived & disposable (`FA-INV-04`): never more authoritative than the
//!   journal; [`BitemporalProjectionIndex::rebuild_from_db`] discards and
//!   deterministically reconstructs the identical state and digest.
//! - Branch-isolated: every key carries `branch_id`, so draft/scenario
//!   entries and `CONTROLS` edges never leak into trunk queries.
//! - Exact arithmetic: checked `i128` weights only, zero floats, canonical
//!   zero-weight pruning so equality and BLAKE3 digests are unique.

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::KernelError;
use fa_journal::genesis::BookContext;
use fa_model::rea::{ReaControlOp, RelationshipKind, RelationshipSpec};
use fa_model::symbols::label;
use fa_model::{ControlPayload, Entry, EntryClass, EntryOrigin, Id128, Writer};
use fa_money::Side;
use fa_time::DateDay;
use fgdb::Database;
use fgdb_crypto::Hasher;
use fgdb_delta_types::DeltaRow;
use fgdb_types::{CommitSeq, VId};

use crate::{RegisterError, entry_from_row, resolve_known_at};

/// Domain separator for canonical Z-set projection digests.
pub const ZSET_PROJECTION_DIGEST_DOMAIN: &[u8] = b"fa:zset-projection:v1";

/// Number of commit-sequence delta batches folded into each Fenwick leaf chunk.
/// Choosing a small power of two bounds tail scans to `< 16` batches while
/// keeping Fenwick prefix depth `O(log_2(N / 16))`.
pub const FENWICK_CHUNK_SIZE: usize = 16;

/// Relationship edge tag matching `fa-model::rea::RelationshipSpec`.
pub const REL_KIND_OWNS: u8 = 1;
pub const REL_KIND_CONTROLS: u8 = 2;
pub const REL_KIND_RELATED_TO: u8 = 3;

/// One exact, finite-support element of the Abelian group `Z[K]` over `i128`
/// weights. Zero-weight entries are always pruned so representation,
/// equality, and canonical digests are unique.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZSet<K: Ord> {
    weights: BTreeMap<K, i128>,
}

impl<K: Ord + Clone> ZSet<K> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            weights: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.weights.is_empty()
    }

    #[must_use]
    pub fn support_len(&self) -> usize {
        self.weights.len()
    }

    #[must_use]
    pub fn weight_of(&self, key: &K) -> i128 {
        self.weights.get(key).copied().unwrap_or(0)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, i128)> {
        self.weights.iter().map(|(k, v)| (k, *v))
    }

    /// Add `delta` to `key`'s weight using checked `i128` arithmetic, pruning
    /// the entry whenever the resulting weight is zero.
    pub fn add_weight(&mut self, key: K, delta: i128) -> Result<(), RegisterError> {
        if delta == 0 {
            return Ok(());
        }
        let next = match self.weights.get(&key) {
            Some(&current) => current.checked_add(delta).ok_or(RegisterError::Overflow)?,
            None => delta,
        };
        if next == 0 {
            self.weights.remove(&key);
        } else {
            self.weights.insert(key, next);
        }
        Ok(())
    }

    /// Abelian group addition `self += other` with exact overflow checking.
    pub fn add_assign(&mut self, other: &Self) -> Result<(), RegisterError> {
        for (key, &delta) in &other.weights {
            self.add_weight(key.clone(), delta)?;
        }
        Ok(())
    }

    /// Exact additive inverse `-self`.
    pub fn negate(&self) -> Result<Self, RegisterError> {
        let mut out = Self::new();
        for (key, &w) in &self.weights {
            let neg = w.checked_neg().ok_or(RegisterError::Overflow)?;
            out.weights.insert(key.clone(), neg);
        }
        Ok(out)
    }

    /// Abelian group subtraction `self - other`.
    pub fn sub(&self, other: &Self) -> Result<Self, RegisterError> {
        let mut out = self.clone();
        for (key, &w) in &other.weights {
            let neg = w.checked_neg().ok_or(RegisterError::Overflow)?;
            out.add_weight(key.clone(), neg)?;
        }
        Ok(out)
    }
}

/// Typed forensic projection atom carried inside a [`ProjectionKey`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProjectionKind {
    /// Exact native mantissa total posted to `(account, unit_id, side)`
    /// (`side`: `0 = Debit`, `1 = Credit`). Pending holds are excluded so
    /// posted balances match Lantern's `SnapshotEntry::posts()` predicate.
    AccountFlow {
        account: VId,
        unit_id: u32,
        side: u8,
    },
    /// Count of posted entries touching `(account, unit_id)`.
    AccountPostingIncidence { account: VId, unit_id: u32 },
    /// Count of posted entries prepared by `principal` touching `account`.
    PrincipalAccountIncidence { principal: VId, account: VId },
    /// Count of approvals recorded on entries of `entry_class`.
    ApproverIncidence { approver: VId, entry_class: u16 },
    /// Valid-time REA relationship edge (`OWNS`, `CONTROLS`, `RELATED_TO`)
    /// active over `[valid_from, valid_to)`. Weight `+1` marks an active
    /// recorded edge; retirement/supersession emits exact additive inverse `-1`.
    RelationshipEdge {
        from: VId,
        to: VId,
        rel_kind: u8,
        pct_num: i128,
        pct_den: u128,
        valid_from: DateDay,
        valid_to: Option<DateDay>,
    },
}

/// Bitemporal, branch-isolated projection key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProjectionKey {
    pub book_id: Id128,
    pub branch_id: Id128,
    pub effective_date: DateDay,
    pub kind: ProjectionKind,
}

impl ProjectionKey {
    fn encode_into(&self, w: &mut Writer) {
        w.fixed(&self.book_id.0)
            .fixed(&self.branch_id.0)
            .i32(self.effective_date.0);
        match &self.kind {
            ProjectionKind::AccountFlow {
                account,
                unit_id,
                side,
            } => {
                w.u8(1).u128(account.0).u32(*unit_id).u8(*side);
            }
            ProjectionKind::AccountPostingIncidence { account, unit_id } => {
                w.u8(2).u128(account.0).u32(*unit_id);
            }
            ProjectionKind::PrincipalAccountIncidence { principal, account } => {
                w.u8(3).u128(principal.0).u128(account.0);
            }
            ProjectionKind::ApproverIncidence {
                approver,
                entry_class,
            } => {
                w.u8(4).u128(approver.0).u16(*entry_class);
            }
            ProjectionKind::RelationshipEdge {
                from,
                to,
                rel_kind,
                pct_num,
                pct_den,
                valid_from,
                valid_to,
            } => {
                w.u8(5)
                    .u128(from.0)
                    .u128(to.0)
                    .u8(*rel_kind)
                    .i128(*pct_num)
                    .u128(*pct_den)
                    .i32(valid_from.0)
                    .opt(valid_to.as_ref(), |w, d| {
                        w.i32(d.0);
                    });
            }
        }
    }
}

/// Canonical BLAKE3 digest of a projected [`ZSet<ProjectionKey>`].
pub fn zset_digest(zset: &ZSet<ProjectionKey>) -> Result<[u8; 32], RegisterError> {
    let mut w = Writer::new();
    let rows: Vec<_> = zset.iter().collect();
    w.list(&rows, |w, (key, weight)| {
        key.encode_into(w);
        w.i128(*weight);
    });
    let bytes = w.finish().map_err(RegisterError::Encoding)?;
    let mut h = Hasher::new();
    h.update(ZSET_PROJECTION_DIGEST_DOMAIN);
    h.update(&bytes);
    Ok(h.finalize().0)
}

/// One commit's sparse Z-set delta in the persistent history log.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CommitDelta {
    seq: CommitSeq,
    entries_ingested: u64,
    delta: ZSet<ProjectionKey>,
}

/// Counted work witness emitted by every indexed query or maintenance advance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProjectionWork {
    /// Fenwick-tree prefix blocks combined (`O(log N)`).
    pub fenwick_blocks_read: u64,
    /// Unchunked/partial-chunk commit deltas scanned (`< FENWICK_CHUNK_SIZE`).
    pub tail_deltas_read: u64,
    /// Total journal commits consumed by the latest incremental `delta_since` advance.
    pub delta_commits_ingested: u64,
    /// Total entries decoded during the latest advance or rebuild.
    pub entries_decoded: u64,
    /// Number of full journal rebuilds executed on this index instance.
    pub full_rebuilds: u64,
}

/// Materialized projection slice returned at a `(branch_id, known_at, effective)`
/// coordinate together with its canonical BLAKE3 digest and counted work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectionSlice {
    pub book_id: Id128,
    pub branch_id: Id128,
    pub known_at: CommitSeq,
    pub effective_from: Option<DateDay>,
    pub effective_through: Option<DateDay>,
    pub zset: ZSet<ProjectionKey>,
    pub digest: [u8; 32],
    pub work: ProjectionWork,
}

/// One buffered unfinalized migration chunk held until its `FINALIZE` control
/// commits (`FA-INV-07`, plan §8.6).
#[derive(Clone, Debug, PartialEq, Eq)]
struct StagedMigrationChunk {
    vid: VId,
    created_at: CommitSeq,
    entry: Entry,
    approvers: Vec<VId>,
}

/// Derived bitemporal Z-set projection index maintained incrementally via
/// `delta_since` with Fenwick-tree prefix checkpoints over `CommitSeq` chunks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitemporalProjectionIndex {
    book_id: Id128,
    watermark: CommitSeq,
    /// Chronological (strictly ascending `CommitSeq`) sparse deltas.
    commits: Vec<CommitDelta>,
    /// 1-indexed Binary Indexed Tree (Fenwick tree) over completed
    /// `FENWICK_CHUNK_SIZE`-commit chunks (`bit[0]` unused sentinel).
    /// Each slot `bit[i]` stores the exact Z-set sum of the dyadic range
    /// `(i - lowbit(i), i]` of completed chunks, giving O(log N) prefix sums
    /// and O(log N) chunk appends without touching historical chunks.
    bit: Vec<ZSet<ProjectionKey>>,
    /// Number of completed chunks currently folded into `bit`.
    completed_chunks: usize,
    /// Staged migration chunks not yet finalized at `watermark` (`FA-INV-07`).
    /// Never emitted into `commits` until their `MigrationControl::FINALIZE`
    /// commits at a strictly later sequence.
    staged_migrations: BTreeMap<VId, Vec<StagedMigrationChunk>>,
    /// Migration runs already finalized at `<= watermark`.
    finalized_migrations: BTreeSet<VId>,
    /// Migration runs already abandoned at `<= watermark` (`FA-INV-07`).
    abandoned_migrations: BTreeSet<VId>,
    /// Pending commits in the active partial chunk (`< FENWICK_CHUNK_SIZE`).
    /// Indices `completed_chunks * FENWICK_CHUNK_SIZE .. commits.len()`.
    total_rebuilds: u64,
    last_advance_commits: u64,
    last_advance_entries: u64,
}

impl BitemporalProjectionIndex {
    /// Construct an empty derived index for `book_id` at watermark `CommitSeq(0)`.
    #[must_use]
    pub fn new(book_id: Id128) -> Self {
        Self {
            book_id,
            watermark: CommitSeq(0),
            commits: Vec::new(),
            bit: vec![ZSet::new()],
            completed_chunks: 0,
            staged_migrations: BTreeMap::new(),
            finalized_migrations: BTreeSet::new(),
            abandoned_migrations: BTreeSet::new(),
            total_rebuilds: 0,
            last_advance_commits: 0,
            last_advance_entries: 0,
        }
    }

    #[must_use]
    pub const fn book_id(&self) -> Id128 {
        self.book_id
    }

    #[must_use]
    pub const fn watermark(&self) -> CommitSeq {
        self.watermark
    }

    #[must_use]
    pub fn indexed_commit_count(&self) -> usize {
        self.commits.len()
    }

    #[must_use]
    pub const fn completed_chunk_count(&self) -> usize {
        self.completed_chunks
    }

    #[must_use]
    pub const fn last_maintenance_work(&self) -> ProjectionWork {
        ProjectionWork {
            fenwick_blocks_read: 0,
            tail_deltas_read: 0,
            delta_commits_ingested: self.last_advance_commits,
            entries_decoded: self.last_advance_entries,
            full_rebuilds: self.total_rebuilds,
        }
    }

    /// Append one pre-extracted `(seq, delta)` batch in strict chronological
    /// `CommitSeq` order. Updates the Fenwick tree in `O(log(chunks))` whenever
    /// a `FENWICK_CHUNK_SIZE` boundary is reached.
    pub fn append_commit_delta(
        &mut self,
        seq: CommitSeq,
        entries_ingested: u64,
        delta: ZSet<ProjectionKey>,
    ) -> Result<(), RegisterError> {
        if seq <= self.watermark {
            return Err(RegisterError::ProjectionDrift(format!(
                "zset projection delta seq {} does not advance watermark {}",
                seq.0, self.watermark.0
            )));
        }
        self.commits.push(CommitDelta {
            seq,
            entries_ingested,
            delta,
        });
        self.watermark = seq;

        let next_chunk_end = self
            .completed_chunks
            .checked_add(1)
            .and_then(|c| c.checked_mul(FENWICK_CHUNK_SIZE))
            .ok_or(RegisterError::Overflow)?;
        if self.commits.len() == next_chunk_end {
            let chunk_start = next_chunk_end
                .checked_sub(FENWICK_CHUNK_SIZE)
                .ok_or(RegisterError::Overflow)?;
            let mut chunk_sum = ZSet::new();
            for item in &self.commits[chunk_start..next_chunk_end] {
                chunk_sum.add_assign(&item.delta)?;
            }
            self.push_fenwick_chunk(chunk_sum)?;
        }
        Ok(())
    }

    /// Append one completed chunk leaf into the 1-indexed Fenwick tree.
    /// For new 1-based index `idx = completed_chunks + 1`, its BIT slot holds
    /// the sum of chunks `(idx - lowbit(idx), idx]`. Because prior slots in
    /// `bit[1..idx]` already aggregate disjoint power-of-two subranges inside
    /// `(idx - lowbit(idx), idx - 1]`, we assemble `bit[idx]` in `O(log idx)`
    /// without mutating any existing slot.
    fn push_fenwick_chunk(
        &mut self,
        mut chunk_sum: ZSet<ProjectionKey>,
    ) -> Result<(), RegisterError> {
        let idx = self
            .completed_chunks
            .checked_add(1)
            .ok_or(RegisterError::Overflow)?;
        let lowbit = idx.isolate_lowest_one();
        let range_start = idx.checked_sub(lowbit).ok_or(RegisterError::Overflow)?;
        let mut cursor = idx.checked_sub(1).ok_or(RegisterError::Overflow)?;
        while cursor > range_start {
            chunk_sum.add_assign(&self.bit[cursor])?;
            let step = cursor.isolate_lowest_one();
            cursor = cursor.checked_sub(step).ok_or(RegisterError::Overflow)?;
        }
        self.bit.push(chunk_sum);
        self.completed_chunks = idx;
        Ok(())
    }

    /// Incrementally advance this derived index from `self.watermark` through
    /// `target` (defaulting to `db.frontier()`) using FrankenGraphDB's
    /// `delta_since` cursor. Visits only commits in `(watermark, target]`,
    /// upholding `FA-INV-07` (migration chunks remain invisible until their
    /// `FINALIZE` control commits at a strictly later sequence).
    pub fn advance_from_db<V: asupersync::fs::Vfs + Clone>(
        &mut self,
        db: &Database<V>,
        book: &BookContext,
        target: Option<CommitSeq>,
    ) -> Result<ProjectionWork, RegisterError> {
        if book.book_id != self.book_id {
            return Err(RegisterError::ProjectionDrift(
                "zset projection book_id mismatch".into(),
            ));
        }
        let basis = resolve_known_at(db, target)?;
        if basis < self.watermark {
            return Err(RegisterError::ProjectionDrift(format!(
                "zset projection target {} precedes watermark {}",
                basis.0, self.watermark.0
            )));
        }
        if basis == self.watermark {
            self.last_advance_commits = 0;
            self.last_advance_entries = 0;
            return Ok(self.last_maintenance_work());
        }

        let mut commits_ingested = 0u64;
        let mut entries_decoded = 0u64;
        let mut cursor = self.watermark;

        let batches = match db.delta_since(self.watermark) {
            Ok(batches) => batches,
            Err(fgdb::ReadError::DeltaCursorRetired { .. }) => {
                // Derived state is disposable (FA-INV-04): when the resident
                // delta window no longer covers `self.watermark` (for example
                // after compaction or reopen), rebuild deterministically from
                // the immutable journal snapshot through `basis` and advance
                // incrementally from there.
                let prior_rebuilds = self.total_rebuilds;
                let mut rebuilt = Self::rebuild_from_db(db, book, Some(basis))?;
                rebuilt.total_rebuilds = prior_rebuilds
                    .checked_add(1)
                    .ok_or(RegisterError::Overflow)?;
                *self = rebuilt;
                return Ok(self.last_maintenance_work());
            }
            Err(error) => return Err(error.into()),
        };
        for batch in batches.take_while(|b| b.commit_seq() <= basis) {
            let seq = batch.commit_seq();
            if cursor.0.checked_add(1) != Some(seq.0) {
                return Err(RegisterError::ProjectionDrift(format!(
                    "zset projection delta_since gap between {} and {}",
                    cursor.0, seq.0
                )));
            }
            let mut commit_entries: Vec<(VId, Entry)> = Vec::new();
            for coordinate in batch.coordinate_entries() {
                for row in &coordinate.rows {
                    match row {
                        DeltaRow::CreateVertex {
                            vid, labels, props, ..
                        } if labels.contains(&label::ENTRY) => {
                            if labels.contains(&label::ENTRY_FRAGMENT) {
                                return Err(KernelError::Corrupt(
                                    "zset delta Entry vertex is dual-labeled as ENTRY_FRAGMENT"
                                        .into(),
                                )
                                .into());
                            }
                            let root = db.vertex_at(*vid, seq)?.ok_or_else(|| {
                                KernelError::Corrupt(
                                    "zset delta Entry lacks its creating row".into(),
                                )
                            })?;
                            if root.created_at != seq
                                || root.labels != *labels
                                || root.props != *props
                            {
                                return Err(KernelError::Corrupt(
                                    "zset delta Entry differs from its immutable creating row"
                                        .into(),
                                )
                                .into());
                            }
                            if let Some(entry) = entry_from_row(db, &root, book, seq)? {
                                entries_decoded = entries_decoded
                                    .checked_add(1)
                                    .ok_or(RegisterError::Overflow)?;
                                commit_entries.push((*vid, entry));
                            }
                        }
                        DeltaRow::LabelMembership { label: l, .. }
                            if *l == label::ENTRY || *l == label::ENTRY_FRAGMENT =>
                        {
                            return Err(KernelError::Corrupt(
                                "zset delta changed immutable Entry membership".into(),
                            )
                            .into());
                        }
                        _ => {}
                    }
                }
            }
            commit_entries.sort_by_key(|(vid, _)| *vid);
            let mut delta = ZSet::new();
            let mut finalized_here: Vec<VId> = Vec::new();
            let mut active_count = 0u64;
            for (vid, entry) in commit_entries {
                let approvers = decode_entry_approvers(db, seq, &entry)?;
                if let EntryOrigin::Migration { run_ref, .. } = &entry.proposal.origin {
                    if self.finalized_migrations.contains(run_ref) {
                        return Err(KernelError::Corrupt(
                            "zset projection saw migration chunk after finalization".into(),
                        )
                        .into());
                    }
                    if self.abandoned_migrations.contains(run_ref) {
                        continue;
                    }
                    self.staged_migrations.entry(*run_ref).or_default().push(
                        StagedMigrationChunk {
                            vid,
                            created_at: seq,
                            entry,
                            approvers,
                        },
                    );
                    continue;
                }
                if let Some(ControlPayload::MigrationControl { run_ref, kind, .. }) =
                    &entry.proposal.control
                {
                    match *kind {
                        fa_journal::migration::kind::FINALIZE => {
                            if self.abandoned_migrations.contains(run_ref) {
                                return Err(KernelError::Corrupt(
                                    "zset projection saw finalization for an abandoned migration"
                                        .into(),
                                )
                                .into());
                            }
                            if !self.finalized_migrations.insert(*run_ref) {
                                return Err(KernelError::Corrupt(
                                    "duplicate migration finalization".into(),
                                )
                                .into());
                            }
                            finalized_here.push(*run_ref);
                        }
                        fa_journal::migration::kind::ABANDON => {
                            self.abandoned_migrations.insert(*run_ref);
                            self.staged_migrations.remove(run_ref);
                        }
                        _ => {}
                    }
                }
                accumulate_pure_entry_delta(&entry, &approvers, &mut delta)?;
                active_count = active_count.checked_add(1).ok_or(RegisterError::Overflow)?;
            }
            if !finalized_here.is_empty() {
                let mut run_vis = BTreeMap::new();
                for run_ref in finalized_here {
                    if let Some(mut chunks) = self.staged_migrations.remove(&run_ref) {
                        chunks.sort_by_key(|c| (c.created_at, c.vid));
                        for chunk in chunks {
                            if chunk.created_at >= seq {
                                return Err(KernelError::Corrupt(
                                    "visible migration chunk lacks a later finalization".into(),
                                )
                                .into());
                            }
                            if !fa_journal::migration::visible_at(
                                db,
                                &chunk.entry,
                                seq,
                                &mut run_vis,
                            )? {
                                continue;
                            }
                            accumulate_pure_entry_delta(
                                &chunk.entry,
                                &chunk.approvers,
                                &mut delta,
                            )?;
                            active_count =
                                active_count.checked_add(1).ok_or(RegisterError::Overflow)?;
                        }
                    }
                }
            }
            self.append_commit_delta(seq, active_count, delta)?;
            commits_ingested = commits_ingested
                .checked_add(1)
                .ok_or(RegisterError::Overflow)?;
            cursor = seq;
        }
        if cursor != basis {
            return Err(RegisterError::ProjectionDrift(format!(
                "zset projection delta_since ended at {} before requested basis {}",
                cursor.0, basis.0
            )));
        }
        self.last_advance_commits = commits_ingested;
        self.last_advance_entries = entries_decoded;
        Ok(self.last_maintenance_work())
    }

    /// Discard derived state and deterministically rebuild from the immutable
    /// journal stream through `known_at` (`FA-INV-04`, `FA-INV-07`).
    pub fn rebuild_from_db<V: asupersync::fs::Vfs + Clone>(
        db: &Database<V>,
        book: &BookContext,
        known_at: Option<CommitSeq>,
    ) -> Result<Self, RegisterError> {
        let seq = resolve_known_at(db, known_at)?;
        let rows = fa_journal::op_witness::vertices_at(db, seq)?;
        let mut all_entries: Vec<(VId, Entry, CommitSeq)> = Vec::new();
        for row in &rows {
            if let Some(entry) = entry_from_row(db, row, book, seq)? {
                all_entries.push((row.vid, entry, row.created_at));
            }
        }
        all_entries.sort_by_key(|(vid, _, created_at)| (*created_at, vid.0));

        let activated = crate::migration_activations(&all_entries)?;
        let mut abandoned: BTreeSet<VId> = BTreeSet::new();
        for (_, entry, _) in &all_entries {
            if let Some(ControlPayload::MigrationControl {
                run_ref,
                kind: fa_journal::migration::kind::ABANDON,
                ..
            }) = &entry.proposal.control
            {
                abandoned.insert(*run_ref);
            }
        }
        let mut by_seq: BTreeMap<CommitSeq, Vec<(VId, Entry, Vec<VId>)>> = BTreeMap::new();
        let mut staged: BTreeMap<VId, Vec<StagedMigrationChunk>> = BTreeMap::new();
        let mut run_vis = BTreeMap::new();
        let mut decoded = 0u64;

        for (vid, entry, recorded_at) in all_entries {
            decoded = decoded.checked_add(1).ok_or(RegisterError::Overflow)?;
            let approvers = decode_entry_approvers(db, recorded_at, &entry)?;
            if let EntryOrigin::Migration { run_ref, .. } = &entry.proposal.origin {
                if let Some(&finalized_at) = activated.get(run_ref) {
                    if finalized_at <= recorded_at {
                        return Err(KernelError::Corrupt(
                            "visible migration chunk lacks a later finalization".into(),
                        )
                        .into());
                    }
                    if fa_journal::migration::visible_at(db, &entry, seq, &mut run_vis)? {
                        by_seq
                            .entry(finalized_at)
                            .or_default()
                            .push((vid, entry, approvers));
                    }
                } else if !abandoned.contains(run_ref) {
                    staged
                        .entry(*run_ref)
                        .or_default()
                        .push(StagedMigrationChunk {
                            vid,
                            created_at: recorded_at,
                            entry,
                            approvers,
                        });
                }
            } else {
                by_seq
                    .entry(recorded_at)
                    .or_default()
                    .push((vid, entry, approvers));
            }
        }

        let mut index = Self::new(book.book_id);
        index.staged_migrations = staged;
        index.finalized_migrations = activated.keys().copied().collect();
        index.abandoned_migrations = abandoned;
        for (commit_seq, mut list) in by_seq {
            list.sort_by_key(|(vid, _, _)| *vid);
            let mut delta = ZSet::new();
            let count = u64::try_from(list.len()).map_err(|_| RegisterError::Overflow)?;
            for (_, entry, approvers) in &list {
                accumulate_pure_entry_delta(entry, approvers, &mut delta)?;
            }
            index.append_commit_delta(commit_seq, count, delta)?;
        }
        // Advance watermark to `seq` even when trailing commits held non-Entry rows.
        if index.watermark < seq {
            index.watermark = seq;
        }
        index.total_rebuilds = 1;
        index.last_advance_entries = decoded;
        index.last_advance_commits = u64::try_from(index.commits.len()).unwrap_or(u64::MAX);
        Ok(index)
    }

    /// Query the exact bitemporal Z-set projection at `(branch_id, known_at)`
    /// optionally filtered to an inclusive effective-date window
    /// `[effective_from, effective_through]`.
    ///
    /// Resolves historical state in `O(log N + |tail| + |output|)` by summing
    /// `O(log N)` Fenwick prefix blocks covering full chunks `<= known_at`,
    /// then folding at most `FENWICK_CHUNK_SIZE - 1` tail commits in the
    /// boundary chunk.
    pub fn query_at(
        &self,
        branch_id: Id128,
        known_at: CommitSeq,
        effective_from: Option<DateDay>,
        effective_through: Option<DateDay>,
    ) -> Result<ProjectionSlice, RegisterError> {
        if known_at > self.watermark {
            return Err(RegisterError::ProjectionDrift(format!(
                "requested known_at {} exceeds zset index watermark {}",
                known_at.0, self.watermark.0
            )));
        }
        // Binary search the prefix of `self.commits` with `c.seq <= known_at`.
        let count = self.commits.partition_point(|c| c.seq <= known_at);
        let full_chunks = count.checked_div(FENWICK_CHUNK_SIZE).unwrap_or(0);
        let tail_start = full_chunks
            .checked_mul(FENWICK_CHUNK_SIZE)
            .ok_or(RegisterError::Overflow)?;

        let mut combined = ZSet::new();
        let mut fenwick_blocks_read = 0u64;
        let mut idx = full_chunks;
        while idx > 0 {
            combined.add_assign(&self.bit[idx])?;
            fenwick_blocks_read = fenwick_blocks_read
                .checked_add(1)
                .ok_or(RegisterError::Overflow)?;
            let step = idx.isolate_lowest_one();
            idx = idx.checked_sub(step).ok_or(RegisterError::Overflow)?;
        }

        let mut tail_deltas_read = 0u64;
        for commit in &self.commits[tail_start..count] {
            combined.add_assign(&commit.delta)?;
            tail_deltas_read = tail_deltas_read
                .checked_add(1)
                .ok_or(RegisterError::Overflow)?;
        }

        // Apply strict branch isolation and optional effective-date bounds.
        let mut filtered = ZSet::new();
        for (key, weight) in combined.iter() {
            if key.book_id != self.book_id || key.branch_id != branch_id {
                continue;
            }
            if !key_matches_effective(key, effective_from, effective_through) {
                continue;
            }
            filtered.add_weight(key.clone(), weight)?;
        }
        let digest = zset_digest(&filtered)?;
        Ok(ProjectionSlice {
            book_id: self.book_id,
            branch_id,
            known_at,
            effective_from,
            effective_through,
            zset: filtered,
            digest,
            work: ProjectionWork {
                fenwick_blocks_read,
                tail_deltas_read,
                delta_commits_ingested: self.last_advance_commits,
                entries_decoded: self.last_advance_entries,
                full_rebuilds: self.total_rebuilds,
            },
        })
    }

    /// Return all active relationship edges (`CONTROLS`, `OWNS`, `RELATED_TO`)
    /// on `branch_id` as known at `known_at` and active on `effective_day`.
    pub fn active_relationships_at(
        &self,
        branch_id: Id128,
        known_at: CommitSeq,
        effective_day: DateDay,
    ) -> Result<(Vec<IndexedRelationship>, ProjectionWork), RegisterError> {
        let slice = self.query_at(
            branch_id,
            known_at,
            Some(effective_day),
            Some(effective_day),
        )?;
        let mut edges = Vec::new();
        for (key, weight) in slice.zset.iter() {
            if weight <= 0 {
                continue;
            }
            if let ProjectionKind::RelationshipEdge {
                from,
                to,
                rel_kind,
                pct_num,
                pct_den,
                valid_from,
                valid_to,
            } = &key.kind
                && effective_day >= *valid_from
                && valid_to.is_none_or(|end| effective_day < end)
            {
                edges.push(IndexedRelationship {
                    from: *from,
                    to: *to,
                    rel_kind: *rel_kind,
                    pct_num: *pct_num,
                    pct_den: *pct_den,
                    valid_from: *valid_from,
                    valid_to: *valid_to,
                    multiplicity: weight,
                });
            }
        }
        Ok((edges, slice.work))
    }

    /// Prove equivalence of this indexed projection at `(branch_id, known_at,
    /// effective)` against a fresh full-journal refold (`FA-INV-04`).
    pub fn verify_against_full_refold<V: asupersync::fs::Vfs + Clone>(
        &self,
        db: &Database<V>,
        book: &BookContext,
        branch_id: Id128,
        known_at: CommitSeq,
        effective_from: Option<DateDay>,
        effective_through: Option<DateDay>,
    ) -> Result<ProjectionSlice, RegisterError> {
        let indexed = self.query_at(branch_id, known_at, effective_from, effective_through)?;
        let rebuilt = Self::rebuild_from_db(db, book, Some(known_at))?;
        let reference = rebuilt.query_at(branch_id, known_at, effective_from, effective_through)?;
        if indexed.digest != reference.digest || indexed.zset != reference.zset {
            return Err(RegisterError::ProjectionDrift(format!(
                "zset projection drift at seq {}: indexed support {} != rebuilt support {}",
                known_at.0,
                indexed.zset.support_len(),
                reference.zset.support_len()
            )));
        }
        Ok(indexed)
    }
}

/// Active valid-time relationship edge resolved from the Z-set projection index.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct IndexedRelationship {
    pub from: VId,
    pub to: VId,
    pub rel_kind: u8,
    pub pct_num: i128,
    pub pct_den: u128,
    pub valid_from: DateDay,
    pub valid_to: Option<DateDay>,
    pub multiplicity: i128,
}

/// Effective-date window filter shared between `BitemporalProjectionIndex::query_at`
/// and Lantern's unindexed `zset_from_snapshot` reference fold so the two can
/// never drift. An inverted window (`effective_from > effective_through`) matches
/// nothing, including open-ended `RelationshipEdge`s.
#[must_use]
pub fn key_matches_effective(
    key: &ProjectionKey,
    effective_from: Option<DateDay>,
    effective_through: Option<DateDay>,
) -> bool {
    if let (Some(start), Some(through)) = (effective_from, effective_through)
        && start > through
    {
        return false;
    }
    match &key.kind {
        ProjectionKind::RelationshipEdge {
            valid_from,
            valid_to,
            ..
        } => {
            // A valid-time edge `[valid_from, valid_to)` overlaps the effective
            // window when `valid_from <= effective_through` and (when bounded
            // below) `valid_to.is_none_or(|end| end > effective_from)`.
            let before_end = effective_through.is_none_or(|through| *valid_from <= through);
            let after_start =
                effective_from.is_none_or(|start| valid_to.is_none_or(|end| end > start));
            before_end && after_start
        }
        _ => {
            let ge_start = effective_from.is_none_or(|start| key.effective_date >= start);
            let le_end = effective_through.is_none_or(|through| key.effective_date <= through);
            ge_start && le_end
        }
    }
}

/// Pure extraction of the Z-set delta for one entry when approval principals
/// are already resolved (shared by both the database maintainer and Lantern's
/// pure in-memory snapshot refold equivalence oracle).
pub fn accumulate_pure_entry_delta(
    entry: &Entry,
    approvers: &[VId],
    delta: &mut ZSet<ProjectionKey>,
) -> Result<(), RegisterError> {
    let proposal = &entry.proposal;
    let book_id = proposal.book_id;
    let branch_id = proposal.branch_id;
    let effective_date = proposal.effective_date;

    // 1. Monetary posting legs (excluding Pending holds, matching SnapshotEntry::posts()).
    if !proposal.legs.is_empty() && proposal.class != EntryClass::PENDING {
        let mut seen_account_units: BTreeSet<(VId, u32)> = BTreeSet::new();
        let mut seen_accounts: BTreeSet<VId> = BTreeSet::new();
        for leg in &proposal.legs {
            let side = match leg.side {
                Side::Debit => 0u8,
                Side::Credit => 1u8,
            };
            delta.add_weight(
                ProjectionKey {
                    book_id,
                    branch_id,
                    effective_date,
                    kind: ProjectionKind::AccountFlow {
                        account: leg.account_ref,
                        unit_id: leg.amount.unit.0,
                        side,
                    },
                },
                leg.amount.mantissa,
            )?;
            seen_account_units.insert((leg.account_ref, leg.amount.unit.0));
            seen_accounts.insert(leg.account_ref);
        }
        for (account, unit_id) in seen_account_units {
            delta.add_weight(
                ProjectionKey {
                    book_id,
                    branch_id,
                    effective_date,
                    kind: ProjectionKind::AccountPostingIncidence { account, unit_id },
                },
                1,
            )?;
        }
        for account in seen_accounts {
            delta.add_weight(
                ProjectionKey {
                    book_id,
                    branch_id,
                    effective_date,
                    kind: ProjectionKind::PrincipalAccountIncidence {
                        principal: proposal.principal_ref,
                        account,
                    },
                },
                1,
            )?;
        }
    }

    // 2. Deduplicated approvers recorded on this entry.
    let mut unique_approvers: BTreeSet<VId> = BTreeSet::new();
    for &approver in approvers {
        unique_approvers.insert(approver);
    }
    for approver in unique_approvers {
        delta.add_weight(
            ProjectionKey {
                book_id,
                branch_id,
                effective_date,
                kind: ProjectionKind::ApproverIncidence {
                    approver,
                    entry_class: proposal.class.0,
                },
            },
            1,
        )?;
    }

    // 3. Valid-time REA relationship controls (`OWNS`, `CONTROLS`, `RELATED_TO`).
    if let Some(ControlPayload::SchemaChange {
        kind,
        canonical_bytes,
    }) = &proposal.control
        && ReaControlOp::is_rea_schema_change_kind(*kind)
    {
        let op = ReaControlOp::decode(*kind, canonical_bytes)
            .map_err(|e| KernelError::Corrupt(format!("zset REA control payload: {e}")))?;
        if let ReaControlOp::RecordRelationship(spec) = op {
            add_relationship_key(book_id, branch_id, &spec, 1, delta)?;
        }
    }

    Ok(())
}

/// Emit an explicit `+1` (record) or `-1` (retire/supersede) relationship delta.
pub(crate) fn add_relationship_key(
    book_id: Id128,
    branch_id: Id128,
    spec: &RelationshipSpec,
    weight: i128,
    delta: &mut ZSet<ProjectionKey>,
) -> Result<(), RegisterError> {
    let (rel_kind, pct_num, pct_den) = match spec.kind {
        RelationshipKind::Owns { pct } => (REL_KIND_OWNS, pct.num(), pct.den()),
        RelationshipKind::Controls => (REL_KIND_CONTROLS, 0, 1),
        RelationshipKind::RelatedTo => (REL_KIND_RELATED_TO, 0, 1),
    };
    delta.add_weight(
        ProjectionKey {
            book_id,
            branch_id,
            effective_date: spec.valid_from,
            kind: ProjectionKind::RelationshipEdge {
                from: spec.from,
                to: spec.to,
                rel_kind,
                pct_num,
                pct_den,
                valid_from: spec.valid_from,
                valid_to: spec.valid_to,
            },
        },
        weight,
    )
}

fn decode_entry_approvers<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    seq: CommitSeq,
    entry: &Entry,
) -> Result<Vec<VId>, RegisterError> {
    let mut approvers = Vec::with_capacity(entry.approvals.len());
    for a in &entry.approvals {
        let Some(row) = db.vertex_at(a.approval_vid, seq)? else {
            return Err(KernelError::Corrupt(
                "zset projection entry cites missing approval vertex".into(),
            )
            .into());
        };
        let payload = fa_journal::rows::bytes(
            &row,
            fa_model::symbols::property::FA_PAYLOAD,
            "approval.payload",
        )?;
        let approval = fa_policy::Approval::decode(&payload)
            .map_err(|e| KernelError::Corrupt(format!("zset approval payload: {e}")))?;
        approvers.push(approval.principal);
    }
    Ok(approvers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_model::OwnershipPct;

    fn key(book: u8, branch: u8, day: i32, account: u128) -> ProjectionKey {
        ProjectionKey {
            book_id: Id128([book; 16]),
            branch_id: Id128([branch; 16]),
            effective_date: DateDay(day),
            kind: ProjectionKind::AccountFlow {
                account: VId(account),
                unit_id: 1,
                side: 0,
            },
        }
    }

    #[test]
    fn zset_abelian_group_axioms_and_zero_pruning() {
        let k1 = key(1, 0, 100, 1000);
        let k2 = key(1, 0, 101, 2000);

        let mut a = ZSet::new();
        a.add_weight(k1.clone(), 500).unwrap();
        a.add_weight(k2.clone(), -250).unwrap();

        let mut b = ZSet::new();
        b.add_weight(k1.clone(), -500).unwrap();
        b.add_weight(k2.clone(), 100).unwrap();

        // Commutativity: a + b == b + a, and exact zero-pruning removes k1.
        let mut ab = a.clone();
        ab.add_assign(&b).unwrap();
        let mut ba = b.clone();
        ba.add_assign(&a).unwrap();
        assert_eq!(ab, ba);
        assert_eq!(ab.weight_of(&k1), 0);
        assert_eq!(ab.support_len(), 1);
        assert_eq!(ab.weight_of(&k2), -150);

        // Additive inverse: a + (-a) == 0.
        let neg_a = a.negate().unwrap();
        let mut zero = a.clone();
        zero.add_assign(&neg_a).unwrap();
        assert!(zero.is_empty());
        assert_eq!(
            zset_digest(&zero).unwrap(),
            zset_digest(&ZSet::new()).unwrap()
        );

        // Overflow refuses cleanly instead of wrapping.
        let mut huge = ZSet::new();
        huge.add_weight(k1.clone(), i128::MAX).unwrap();
        assert!(matches!(
            huge.add_weight(k1, 1),
            Err(RegisterError::Overflow)
        ));
    }

    #[test]
    fn fenwick_prefix_matches_naive_fold_and_scales_logarithmically_across_512_commits() {
        let book_id = Id128([7u8; 16]);
        let trunk = Id128::TRUNK;
        let draft_branch = Id128([99u8; 16]);
        let mut index = BitemporalProjectionIndex::new(book_id);
        let mut naive_history: Vec<(CommitSeq, ZSet<ProjectionKey>)> = Vec::new();

        // Commit 512 bitemporal batches across trunk + draft branch, including
        // CONTROLS edge creation and later additive-inverse retirement.
        let control_spec = RelationshipSpec {
            from: VId(10),
            to: VId(20),
            kind: RelationshipKind::Controls,
            basis: "board-resolution".into(),
            valid_from: DateDay(10),
            valid_to: Some(DateDay(300)),
        };
        let draft_control_spec = RelationshipSpec {
            from: VId(10),
            to: VId(99),
            kind: RelationshipKind::Controls,
            basis: "hypothetical-draft".into(),
            valid_from: DateDay(10),
            valid_to: None,
        };
        let owns_spec = RelationshipSpec {
            from: VId(10),
            to: VId(30),
            kind: RelationshipKind::Owns {
                pct: OwnershipPct::new(4, 5).unwrap(),
            },
            basis: "share-register".into(),
            valid_from: DateDay(1),
            valid_to: None,
        };

        for step in 1u64..=512 {
            let seq = CommitSeq(step);
            let mut delta = ZSet::new();
            let day = i32::try_from((step % 90) + 1).unwrap();
            let acct = u128::from((step % 12) + 1000);
            let branch = if step % 17 == 0 { draft_branch } else { trunk };
            let amount = i128::from(step * 100);
            delta
                .add_weight(
                    ProjectionKey {
                        book_id,
                        branch_id: branch,
                        effective_date: DateDay(day),
                        kind: ProjectionKind::AccountFlow {
                            account: VId(acct),
                            unit_id: 1,
                            side: 0,
                        },
                    },
                    amount,
                )
                .unwrap();
            if step == 20 {
                add_relationship_key(book_id, trunk, &control_spec, 1, &mut delta).unwrap();
                add_relationship_key(book_id, trunk, &owns_spec, 1, &mut delta).unwrap();
            }
            if step == 45 {
                // Draft branch CONTROLS edge must NEVER leak into trunk queries.
                add_relationship_key(book_id, draft_branch, &draft_control_spec, 1, &mut delta)
                    .unwrap();
            }
            if step == 250 {
                // Retire the trunk CONTROLS edge via exact additive inverse -1.
                add_relationship_key(book_id, trunk, &control_spec, -1, &mut delta).unwrap();
            }
            index.append_commit_delta(seq, 1, delta.clone()).unwrap();
            naive_history.push((seq, delta));
        }

        // Verify exact equivalence at 10 diverse historical commit sequences
        // (including chunk boundaries, pre-retirement, post-retirement, and head).
        for &probe in &[1u64, 15, 16, 17, 20, 45, 127, 249, 250, 512] {
            let mut expected = ZSet::new();
            for (seq, d) in &naive_history {
                if seq.0 <= probe {
                    for (k, w) in d.iter() {
                        if k.branch_id == trunk {
                            expected.add_weight(k.clone(), w).unwrap();
                        }
                    }
                }
            }
            let slice = index.query_at(trunk, CommitSeq(probe), None, None).unwrap();
            assert_eq!(slice.zset, expected, "mismatch at known_at={probe}");
            assert_eq!(slice.digest, zset_digest(&expected).unwrap());
            // O(log_2(512/16)) = O(5) Fenwick blocks max, and < 16 tail deltas!
            assert!(
                slice.work.fenwick_blocks_read <= 6,
                "expected O(log N) Fenwick blocks, saw {}",
                slice.work.fenwick_blocks_read
            );
            assert!(
                slice.work.tail_deltas_read < u64::try_from(FENWICK_CHUNK_SIZE).unwrap(),
                "tail scan must stay strictly below chunk size"
            );
        }

        // Historical CONTROLS edge semantics: visible at seq 100 on day 50,
        // retired at seq 300 on day 50, and draft edge never leaks into trunk!
        let (active_at_100, _) = index
            .active_relationships_at(trunk, CommitSeq(100), DateDay(50))
            .unwrap();
        assert_eq!(active_at_100.len(), 2);
        assert!(
            active_at_100
                .iter()
                .any(|e| e.rel_kind == REL_KIND_CONTROLS && e.to == VId(20))
        );
        assert!(!active_at_100.iter().any(|e| e.to == VId(99)));

        let (active_at_300, _) = index
            .active_relationships_at(trunk, CommitSeq(300), DateDay(50))
            .unwrap();
        assert_eq!(active_at_300.len(), 1);
        assert!(active_at_300.iter().all(|e| e.rel_kind == REL_KIND_OWNS));

        // Draft branch sees its own CONTROLS edge on day 50.
        let (draft_active, _) = index
            .active_relationships_at(draft_branch, CommitSeq(100), DateDay(50))
            .unwrap();
        assert_eq!(draft_active.len(), 1);
        assert_eq!(draft_active[0].to, VId(99));

        // Outside valid-time window `[10, 300)` at seq 100: CONTROLS edge is inactive on day 300.
        let (after_valid_to, _) = index
            .active_relationships_at(trunk, CommitSeq(100), DateDay(300))
            .unwrap();
        assert!(
            after_valid_to
                .iter()
                .all(|e| e.rel_kind != REL_KIND_CONTROLS)
        );

        // Inverted effective-date window `[200, 100]` matches nothing, including
        // open-ended `OWNS` relationship edges.
        let inverted = index
            .query_at(
                trunk,
                CommitSeq(100),
                Some(DateDay(200)),
                Some(DateDay(100)),
            )
            .unwrap();
        assert!(
            inverted.zset.is_empty(),
            "inverted effective window must match zero keys"
        );

        // Negative control: querying past watermark fails cleanly.
        assert!(matches!(
            index.query_at(trunk, CommitSeq(513), None, None),
            Err(RegisterError::ProjectionDrift(_))
        ));
    }

    #[test]
    fn advance_from_db_rebuilds_cleanly_on_retired_delta_window_and_resumes_incremental_advance() {
        use asupersync::Budget;
        use asupersync::runtime::RuntimeBuilder;
        use fa_journal::rows::scalar_bytes;
        use fa_model::symbols::{property, relation};
        use fa_model::{EntryPayload, Erasable, LegPayload, Oid, SealKey, SymbolTable};
        use fa_money::{Amount, UnitRegistry};
        use fa_time::FiscalCalendar;
        use fgdb::{DatabaseKeys, MemVfs, WriteBatch};
        use fgdb_types::context::PurposeContexts;
        use fgdb_types::ids::DatabaseSecurityNamespaceId;

        let runtime = RuntimeBuilder::current_thread().build().expect("runtime");
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let vfs = MemVfs::new().expect("mem vfs");
        let keys = DatabaseKeys::new(
            [0x91; 32],
            DatabaseSecurityNamespaceId([0x92; 32]),
            [0x93; 32],
        );
        let mut db = runtime
            .block_on(Database::create_with_vfs(
                &cx.commit(),
                vfs.clone(),
                vfs.database_dir(),
                keys.clone(),
            ))
            .expect("create db");
        let book = BookContext {
            book_id: Id128([0x94; 16]),
            calendar: FiscalCalendar::monthly("zset-reopen", 1, 1).expect("cal"),
            units: UnitRegistry::with_defaults(),
            seal_key: SealKey([0x95; 32]),
            symbols: SymbolTable::compiled(),
        };
        let usd = book.units.lookup("USD").expect("USD");
        let make_entry = |key: &str, day: i32, cents: i128, origin: EntryOrigin| -> Entry {
            let legs = vec![
                LegPayload::simple(Side::Debit, VId(100), Amount::new(usd, cents)),
                LegPayload::simple(Side::Credit, VId(200), Amount::new(usd, cents)),
            ];
            EntryPayload {
                schema_minor: fa_model::entry::SCHEMA_MINOR,
                book_id: book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: DateDay(day),
                document_date: None,
                description: Erasable::seal(
                    &key.to_string(),
                    None,
                    &book.seal_key,
                    [0x96; 32],
                    [0x97; 24],
                ),
                effective_period: None,
                unit_totals: EntryPayload::fold_unit_totals(&legs).expect("unit totals"),
                legs,
                control: None,
                base_totals: None,
                idempotency_key: key.as_bytes().to_vec(),
                origin,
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
            .expect("seal entry")
        };
        let make_abandon = |key: &str, run_ref: VId| -> Entry {
            EntryPayload {
                schema_minor: fa_model::entry::SCHEMA_MINOR,
                book_id: book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::MIGRATION_CONTROL,
                effective_date: DateDay(20_000),
                document_date: None,
                description: Erasable::seal(
                    &key.to_string(),
                    None,
                    &book.seal_key,
                    [0x96; 32],
                    [0x97; 24],
                ),
                effective_period: None,
                unit_totals: Vec::new(),
                legs: Vec::new(),
                control: Some(ControlPayload::MigrationControl {
                    run_ref,
                    kind: fa_journal::migration::kind::ABANDON,
                    tie_out_digest: [0xA1; 32],
                }),
                base_totals: None,
                idempotency_key: key.as_bytes().to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([0x98; 32]),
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
            .expect("seal abandon")
        };
        let intent_origin = EntryOrigin::Intent {
            intent_oid: Oid([0x98; 32]),
            intent_kind: 1,
        };
        let write_entry =
            |target_db: &mut Database<MemVfs>, vid: VId, entry: &Entry| -> CommitSeq {
                let mut batch = WriteBatch::new(relation::IN_BOOK);
                batch.create_vertex(
                    vid,
                    vec![label::ENTRY],
                    vec![
                        (
                            property::BOOK_ID,
                            scalar_bytes("entry.book", book.book_id.0.to_vec())
                                .expect("book scalar"),
                        ),
                        (
                            property::FA_PAYLOAD,
                            scalar_bytes("entry.payload", entry.encode().expect("encode"))
                                .expect("payload scalar"),
                        ),
                    ],
                );
                runtime
                    .block_on(target_db.write(&cx.commit(), batch))
                    .expect("write entry")
            };

        let e1 = make_entry("zset-reopen-1", 20_001, 1_000, intent_origin.clone());
        let seq1 = write_entry(&mut db, VId(1), &e1);
        let mut stale_warm = BitemporalProjectionIndex::new(book.book_id);
        let warm_work = stale_warm
            .advance_from_db(&db, &book, None)
            .expect("warm incremental advance");
        assert_eq!(stale_warm.watermark(), seq1);
        assert_eq!(warm_work.full_rebuilds, 0);

        let e2 = make_entry("zset-reopen-2", 20_002, 2_500, intent_origin.clone());
        let seq2 = write_entry(&mut db, VId(2), &e2);
        drop(db);

        // Reopen retires delta_since(0) and delta_since(seq1): retained_after == seq2.
        let mut reopened = runtime
            .block_on(Database::open_with_vfs(
                &cx.commit(),
                vfs.clone(),
                vfs.database_dir(),
                keys,
            ))
            .expect("reopen db");
        assert!(matches!(
            reopened.delta_since(CommitSeq(0)),
            Err(fgdb::ReadError::DeltaCursorRetired { .. })
        ));
        assert!(matches!(
            reopened.delta_since(seq1),
            Err(fgdb::ReadError::DeltaCursorRetired { .. })
        ));

        // 1. Fresh index at watermark 0 recovers cleanly via rebuild fallback.
        let mut fresh = BitemporalProjectionIndex::new(book.book_id);
        let fresh_work = fresh
            .advance_from_db(&reopened, &book, None)
            .expect("fresh index must fall back cleanly on retired delta window");
        assert_eq!(fresh.watermark(), seq2);
        assert_eq!(fresh_work.full_rebuilds, 1);

        // 2. Stale warm index from seq1 recovers cleanly via rebuild fallback.
        let stale_work = stale_warm
            .advance_from_db(&reopened, &book, None)
            .expect("stale warm index must fall back cleanly on retired delta window");
        assert_eq!(stale_warm.watermark(), seq2);
        assert_eq!(stale_work.full_rebuilds, 1);

        // 3. Commit after reopen (including an ABANDON + late chunk for that
        //    abandoned run) resumes incremental delta_since advance without a
        //    second rebuild and agrees with rebuild_from_db bit-for-bit.
        let abandoned_run = VId(9_900);
        let abandon = make_abandon("zset-abandon-run", abandoned_run);
        let _seq_abandon = write_entry(&mut reopened, VId(3), &abandon);
        let late_chunk = make_entry(
            "zset-abandoned-chunk",
            20_003,
            9_999,
            EntryOrigin::Migration {
                run_ref: abandoned_run,
                source_system: "LegacyERP".into(),
                source_id: Erasable::seal(
                    &"ABANDONED-CHUNK-1".to_string(),
                    None,
                    &book.seal_key,
                    [0x99; 32],
                    [0x9A; 24],
                ),
                source_recorded_at_ns: None,
                source_entered_by: None,
                source_approved_by: None,
                batch_oid: Oid([0x9B; 32]),
            },
        );
        let _seq_late = write_entry(&mut reopened, VId(4), &late_chunk);
        let e3 = make_entry("zset-reopen-3", 20_003, 700, intent_origin);
        let seq3 = write_entry(&mut reopened, VId(5), &e3);

        let resumed_work = stale_warm
            .advance_from_db(&reopened, &book, None)
            .expect("post-reopen incremental advance must succeed");
        assert_eq!(stale_warm.watermark(), seq3);
        assert_eq!(
            resumed_work.full_rebuilds, 1,
            "post-reopen advance must stay incremental without triggering another rebuild"
        );
        assert_eq!(resumed_work.delta_commits_ingested, 3);
        assert!(
            !stale_warm.staged_migrations.contains_key(&abandoned_run),
            "late migration chunk for an abandoned run must not be staged"
        );

        let oracle = BitemporalProjectionIndex::rebuild_from_db(&reopened, &book, None)
            .expect("oracle rebuild");
        for at in [seq1, seq2, seq3] {
            let actual = stale_warm
                .query_at(Id128::TRUNK, at, None, None)
                .expect("stale_warm query");
            let expected = oracle
                .query_at(Id128::TRUNK, at, None, None)
                .expect("oracle query");
            assert_eq!(
                actual.digest, expected.digest,
                "digest mismatch at {}",
                at.0
            );
            assert_eq!(actual.zset, expected.zset, "zset mismatch at {}", at.0);
        }

        // Planted negative controls: beyond-frontier and backward targets must
        // refuse without mutating watermark or triggering a spurious rebuild.
        let future = CommitSeq(seq3.0.saturating_add(5));
        let future_err = stale_warm
            .advance_from_db(&reopened, &book, Some(future))
            .expect_err("beyond-frontier target must fail");
        assert!(
            matches!(future_err, RegisterError::InvalidSelection(_)),
            "expected InvalidSelection for beyond-frontier target, got {future_err:?}"
        );
        let backward_err = stale_warm
            .advance_from_db(&reopened, &book, Some(seq1))
            .expect_err("backward target must fail");
        assert!(matches!(backward_err, RegisterError::ProjectionDrift(_)));
        assert_eq!(stale_warm.watermark(), seq3);
        assert_eq!(stale_warm.last_maintenance_work().full_rebuilds, 1);
    }
}
