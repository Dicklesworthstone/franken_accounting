//! Typed views over stored vertices, and the identities the kernel derives
//! beyond fa-model's (legs, edges, the book vertex).

use std::collections::BTreeMap;

use fa_model::symbols::property;
use fa_model::{Entry, EntryClass, EntryPayload, Id128, SupersessionKind, account_vid};
use fa_time::{DateDay, PeriodKind, PeriodState};
use fgdb::VertexRow;
use fgdb_crypto::Hasher;
use fgdb_delta_types::{PropertyKeyId, RelationId};
use fgdb_types::{CanonicalScalar, CommitSeq, EId, VId};

use crate::genesis::UnitPolicy;
use crate::limit::BalanceLimit;
use crate::refusal::KernelError;

/// The Chronicle marker of the commit at `at`, when its batch is retained.
/// Markers chain to their predecessor, so two databases whose markers at
/// `at` agree have the same committed prefix through `at` (fa-rcw1: a
/// carried history is only ever extended on the database it describes).
pub fn marker_at<V: asupersync::fs::Vfs + Clone>(
    db: &fgdb::Database<V>,
    at: CommitSeq,
) -> Result<Option<fgdb_types::MarkerRef>, KernelError> {
    let Some(before) = at.0.checked_sub(1) else {
        return Ok(None);
    };
    Ok(db
        .delta_since(CommitSeq(before))?
        .next()
        .filter(|batch| batch.commit_seq() == at)
        .map(|batch| batch.commit_marker_identity()))
}

/// Like [`marker_at`], but treats a retired delta window (`DeltaCursorRetired`)
/// as `Ok(None)` so optional history/checkpoint memos degrade cleanly to fresh
/// snapshot reads after reopen or compaction while genuine read/frontier errors
/// still propagate.
pub fn marker_at_if_retained<V: asupersync::fs::Vfs + Clone>(
    db: &fgdb::Database<V>,
    at: CommitSeq,
) -> Result<Option<fgdb_types::MarkerRef>, KernelError> {
    match marker_at(db, at) {
        Ok(marker) => Ok(marker),
        Err(KernelError::Read(fgdb::ReadError::DeltaCursorRetired { .. })) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The commit that created `vid`, as visible at `known_at`.
/// `VertexRow.created_at` dates the row's current version, so it moves with
/// every property change: a period's close, an account's new limit, a
/// document's custody transfer. A vertex of these kinds is never removed and
/// made again, so its presence is monotone and point reads of earlier
/// snapshots find the first one that has it.
pub fn first_visible_at<V: asupersync::fs::Vfs + Clone>(
    db: &fgdb::Database<V>,
    vid: VId,
    known_at: CommitSeq,
) -> Result<Option<CommitSeq>, KernelError> {
    let Some(row) = db.vertex_at(vid, known_at)? else {
        return Ok(None);
    };
    let mut first = 0;
    let mut last = row.created_at.0.min(known_at.0);
    while first < last {
        let middle = first + (last - first) / 2;
        if db.vertex_at(vid, CommitSeq(middle))?.is_some() {
            last = middle;
        } else {
            first = middle + 1;
        }
    }
    Ok(Some(CommitSeq(first)))
}

/// A property value as the substrate stores and returns it. Writes take a
/// [`CanonicalScalar`]; read a stored value back through [`stored_scalar`],
/// [`prop`], [`same_props`] or [`ScalarReads`], so the stored type is named in
/// this module only.
pub type StoredValue = CanonicalScalar;

/// The scalar a stored value holds.
#[must_use]
pub fn stored_scalar(value: &StoredValue) -> &CanonicalScalar {
    value
}

/// The scalar a stored value holds, for a caller that must copy it exactly.
#[must_use]
pub fn exact_scalar(value: &StoredValue) -> Option<&CanonicalScalar> {
    Some(value)
}

/// Stored properties in the form a write takes, or `None` when a value has no
/// scalar form.
#[must_use]
pub fn scalar_props(
    props: &[(PropertyKeyId, StoredValue)],
) -> Option<Vec<(PropertyKeyId, CanonicalScalar)>> {
    props
        .iter()
        .map(|(key, value)| Some((*key, exact_scalar(value)?.clone())))
        .collect()
}

/// Whether stored properties are exactly `expected`, in order.
#[must_use]
pub fn same_props(
    stored: &[(PropertyKeyId, StoredValue)],
    expected: &[(PropertyKeyId, CanonicalScalar)],
) -> bool {
    stored.len() == expected.len()
        && stored
            .iter()
            .zip(expected)
            .all(|((key, value), (want_key, want))| key == want_key && stored_scalar(value) == want)
}

/// Property point reads that keep the transaction's witness and return the
/// scalar the kernel wrote.
pub trait ScalarReads {
    fn vertex_scalar<V: asupersync::fs::Vfs + Clone>(
        &self,
        db: &fgdb::Database<V>,
        vid: VId,
        key: PropertyKeyId,
    ) -> Result<Option<CanonicalScalar>, KernelError>;
}

impl ScalarReads for fgdb::WriteTxn {
    fn vertex_scalar<V: asupersync::fs::Vfs + Clone>(
        &self,
        db: &fgdb::Database<V>,
        vid: VId,
        key: PropertyKeyId,
    ) -> Result<Option<CanonicalScalar>, KernelError> {
        Ok(self.vertex_property(db, vid, key)?)
    }
}

/// The scalar stored under `key`. A null property is an absent one, as in the
/// query language: legs written before `leg_mirrors` omitted it hold a null
/// `amount`, and the substrate stores no null at all since fgdb-e26tv.
pub fn prop(row: &VertexRow, key: PropertyKeyId) -> Option<&CanonicalScalar> {
    row.props
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| stored_scalar(v))
        .filter(|v| !matches!(v, CanonicalScalar::Null))
}

pub fn int(row: &VertexRow, key: PropertyKeyId, what: &str) -> Result<i64, KernelError> {
    match prop(row, key) {
        Some(CanonicalScalar::Int(i)) => Ok(*i),
        other => Err(KernelError::Corrupt(format!(
            "{what}: expected Int, found {other:?}"
        ))),
    }
}

pub fn text(row: &VertexRow, key: PropertyKeyId, what: &str) -> Result<String, KernelError> {
    match prop(row, key) {
        Some(CanonicalScalar::Text(t)) => core::str::from_utf8(t.as_bytes())
            .map(str::to_string)
            .map_err(|_| KernelError::Corrupt(format!("{what}: text is not UTF-8"))),
        other => Err(KernelError::Corrupt(format!(
            "{what}: expected Text, found {other:?}"
        ))),
    }
}

pub fn bytes(row: &VertexRow, key: PropertyKeyId, what: &str) -> Result<Vec<u8>, KernelError> {
    match prop(row, key) {
        Some(CanonicalScalar::Bytes(b)) => Ok(b.as_slice().to_vec()),
        other => Err(KernelError::Corrupt(format!(
            "{what}: expected Bytes, found {other:?}"
        ))),
    }
}

pub fn scalar_text(what: &'static str, s: &str) -> Result<CanonicalScalar, KernelError> {
    CanonicalScalar::ucs_basic_text(s).map_err(|_| KernelError::Scalar(what))
}

pub fn scalar_bytes(what: &'static str, b: Vec<u8>) -> Result<CanonicalScalar, KernelError> {
    CanonicalScalar::bytes(b).map_err(|_| KernelError::Scalar(what))
}

/// The root vertex of the one book a store holds:
/// `H("fa:vid:book-root:v1")`. Fixed so a reopened store finds its book
/// before it knows the book id.
#[must_use]
pub fn book_root() -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:book-root:v1");
    vid_from(h)
}

/// `vid(Reversal of T) = H("fa:vid:reversal:v1" ‖ T.vid)`: one reversal per
/// target by identity, so a second reversal is a point conflict (plan §4.9).
#[must_use]
pub fn reversal_vid(target: VId) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:reversal:v1");
    h.update(&target.0.to_le_bytes());
    vid_from(h)
}

/// `vid(Replacement of T) = H("fa:vid:replacement:v1" ‖ T.vid)`:
/// the corrected member of an atomic pair has one identity regardless of
/// the caller's chosen idempotency key (plan §8.2).
#[must_use]
pub fn replacement_vid(target: VId) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:replacement:v1");
    h.update(&target.0.to_le_bytes());
    vid_from(h)
}

/// The `applied` mirror of a Leg vertex: the sum of live applications
/// against it (plan §5.7), kept as a point-read witness so a concurrent
/// application is a first-committer-wins conflict. Derived; `fa verify
/// open-items` refolds it from the SETTLES/UNSETTLES payloads. `None` when
/// the mirror is absent — the kernel writes it on every leg it creates, so
/// an absent mirror is corruption to the kernel ([`applied_witness`]) and
/// drift to the verifier, never an implicit zero.
pub fn applied(row: &VertexRow) -> Result<Option<i128>, KernelError> {
    match prop(row, property::APPLIED) {
        None => Ok(None),
        Some(CanonicalScalar::Bytes(b)) => {
            let raw: [u8; 16] = b
                .as_slice()
                .try_into()
                .map_err(|_| KernelError::Corrupt("leg applied mirror width".into()))?;
            Ok(Some(i128::from_le_bytes(raw)))
        }
        other => Err(KernelError::Corrupt(format!(
            "leg applied mirror: {other:?}"
        ))),
    }
}

/// The `applied` mirror as the kernel witnesses it: present and
/// non-negative, or corruption. (The caller also bounds it by the leg: a
/// mirror above `original − applied_out` is corruption too.) There is no
/// repair command yet; `fa verify open-items` names the leg.
pub fn applied_witness(row: &VertexRow) -> Result<i128, KernelError> {
    match applied(row)? {
        None => Err(KernelError::Corrupt(format!(
            "leg {:032x} has no applied mirror; `fa verify open-items` names it; no application is admitted against it",
            row.vid.0
        ))),
        Some(v) if v < 0 => Err(KernelError::Corrupt(format!(
            "leg {:032x} has a negative applied mirror ({v}); `fa verify open-items` names it",
            row.vid.0
        ))),
        Some(v) => Ok(v),
    }
}

/// The scalar form of an `applied` mirror or a SETTLES/UNSETTLES amount.
pub fn mantissa_scalar(what: &'static str, mantissa: i128) -> Result<CanonicalScalar, KernelError> {
    scalar_bytes(what, mantissa.to_le_bytes().to_vec())
}

/// `vid(Resolution) = H("fa:vid:resolution:v1" ‖ pending_vid)` (plan §5.4):
/// one resolution per pending entry, so a manual void racing the sweep is a
/// point conflict on the identity, never a double release.
#[must_use]
pub fn resolution_vid(pending: VId) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:resolution:v1");
    h.update(&pending.0.to_le_bytes());
    vid_from(h)
}

/// The vid `proposal` has once it is posted (plan §4.9): from what it
/// reverses, replaces or resolves, or else from its key. `None` when it is of
/// such a class and names no target. A migrated entry's vid depends on its
/// run as well ([`fa_model::migration_entry_vid`]) and is not given here.
#[must_use]
pub fn proposal_vid(proposal: &EntryPayload) -> Option<VId> {
    match proposal.class {
        EntryClass::REVERSAL => proposal
            .supersession
            .first()
            .map(|link| reversal_vid(link.target.vid)),
        EntryClass::REPLACEMENT => match proposal.supersession.as_slice() {
            [link] if link.kind == SupersessionKind::Replaces => {
                Some(replacement_vid(link.target.vid))
            }
            _ => None,
        },
        EntryClass::RESOLUTION => proposal
            .pending
            .as_ref()
            .and_then(|pending| pending.resolution_of)
            .map(|target| resolution_vid(target.vid)),
        _ => Some(fa_model::entry_vid(
            proposal.book_id,
            &proposal.principal_ref.0.to_le_bytes(),
            &proposal.idempotency_key,
        )),
    }
}

/// The holds that `entries`, all those of one snapshot, resolve, each with
/// the commit that resolved it. A missing, altered or twice resolved target
/// is corruption, not an absent reservation.
pub fn resolutions(
    entries: &[(VId, Entry, CommitSeq)],
) -> Result<BTreeMap<VId, CommitSeq>, KernelError> {
    let by_id: BTreeMap<_, _> = entries.iter().map(|(id, e, seq)| (*id, (e, seq))).collect();
    let mut resolved = BTreeMap::new();
    for (vid, entry, seq) in entries {
        if entry.proposal.class != EntryClass::RESOLUTION {
            continue;
        }
        let target = entry
            .proposal
            .pending
            .as_ref()
            .and_then(|p| p.resolution_of)
            .ok_or_else(|| KernelError::Corrupt("resolution has no pending target".into()))?;
        let Some((original, original_seq)) = by_id.get(&target.vid) else {
            return Err(KernelError::Corrupt("resolution target is missing".into()));
        };
        if original.proposal.class != EntryClass::PENDING
            || original.entry_digest != target.entry_digest
            // An earlier batch member and its resolution publish atomically.
            // Their VId order is not their staging order; both are visible at
            // this frontier, with the exact target digest and derived identity.
            || *original_seq > seq
            || *vid != resolution_vid(target.vid)
            || resolved.insert(target.vid, *seq).is_some()
        {
            return Err(KernelError::Corrupt(
                "invalid or duplicate pending resolution".into(),
            ));
        }
    }
    Ok(resolved)
}

/// `vid(SweepCursor) = H("fa:vid:sweep-cursor:v1" ‖ tick_vid ‖ last_pending_vid)`
/// (plan §5.4): one cursor per (tick, position), so two sweeps racing over
/// the same batch are a point conflict on the identity.
#[must_use]
pub fn sweep_cursor_vid(tick: VId, last_pending: VId) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:sweep-cursor:v1");
    h.update(&tick.0.to_le_bytes());
    h.update(&last_pending.0.to_le_bytes());
    vid_from(h)
}

/// The book's intrinsic System principal, `H("fa:vid:system-principal:v1" ‖
/// book_id)`: the preparer of every entry the book mints itself (expiry
/// sweeps, scheduled reversals, plan §5.4, §7.6), whoever triggered it.
#[must_use]
pub fn system_principal(book: Id128) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:system-principal:v1");
    h.update(&book.0);
    vid_from(h)
}

/// `vid(ReversalSchedule) = H("fa:vid:reversal-schedule:v1" ‖ target_vid)`
/// (plan §7.6): one schedule per scheduled target, created in its commit.
#[must_use]
pub fn schedule_vid(target: VId) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:reversal-schedule:v1");
    h.update(&target.0.to_le_bytes());
    vid_from(h)
}

/// `vid(ScheduleCancelled) = H("fa:vid:schedule-cancel:v1" ‖ schedule_vid)`:
/// a schedule is cancelled at most once (FA-INV-08).
#[must_use]
pub fn schedule_cancel_vid(schedule: VId) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:schedule-cancel:v1");
    h.update(&schedule.0.to_le_bytes());
    vid_from(h)
}

/// `vid(SweepCursor of the reversal sweep) = H("fa:vid:schedule-cursor:v1" ‖
/// tick_vid ‖ last_target_vid)`.
#[must_use]
pub fn schedule_cursor_vid(tick: VId, last_target: VId) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:schedule-cursor:v1");
    h.update(&tick.0.to_le_bytes());
    h.update(&last_target.0.to_le_bytes());
    vid_from(h)
}

/// Deterministic identity of the disposable sweep index root
/// (`H("fa:vid:sweep-index:v1")`, plan §5.4, §7.6, FA-CFG-02).
#[must_use]
pub fn sweep_index_vid() -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:sweep-index:v1");
    vid_from(h)
}

/// Deterministic identity of one disposable sweep-index page
/// (`H("fa:vid:sweep-index-page:v1" ‖ [kind] ‖ page.to_le_bytes())`).
#[must_use]
pub fn sweep_index_page_vid(kind: u8, page: u32) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:sweep-index-page:v1");
    h.update(&[kind]);
    h.update(&page.to_le_bytes());
    vid_from(h)
}

/// `vid(Leg) = H("fa:vid:leg:v1" ‖ entry_vid ‖ ordinal)`.
#[must_use]
pub fn leg_vid(entry: VId, ordinal: u16) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:leg:v1");
    h.update(&entry.0.to_le_bytes());
    h.update(&ordinal.to_le_bytes());
    vid_from(h)
}

/// `eid = H("fa:eid:v1" ‖ relation ‖ src ‖ dst)`: one edge per
/// (relation, src, dst), so a duplicate is a point conflict.
#[must_use]
pub fn edge_id(relation: RelationId, src: VId, dst: VId) -> EId {
    let mut h = Hasher::new();
    h.update(b"fa:eid:v1");
    h.update(&relation.0.to_le_bytes());
    h.update(&src.0.to_le_bytes());
    h.update(&dst.0.to_le_bytes());
    let d = h.finalize();
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d.0[..16]);
    EId(u128::from_le_bytes(lo))
}

fn vid_from(h: Hasher) -> VId {
    let d = h.finalize();
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d.0[..16]);
    VId(u128::from_le_bytes(lo))
}

/// An `Account` vertex as the kernel reads it (plan §4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountRow {
    pub vid: VId,
    pub code: String,
    pub name: String,
    pub account_type: u8,
    /// 0 = debit-normal, 1 = credit-normal.
    pub normal_balance: u8,
    pub is_leaf: bool,
    pub unit_policy: UnitPolicy,
    /// The balance limit (plan §5.4–5.5), when the chart declared one.
    pub limit: Option<BalanceLimit>,
    pub created_at: CommitSeq,
}

impl AccountRow {
    /// The account as refusals name it: "account 6000 Travel".
    #[must_use]
    pub fn shown(&self) -> String {
        format!("account {} {}", self.code, self.name)
    }

    /// The account as a refusal's typed subject.
    #[must_use]
    pub fn locus(&self) -> crate::refusal::Locus {
        crate::refusal::Locus::Object {
            code: self.code.clone(),
            id: self.vid,
        }
    }

    pub fn decode(row: &VertexRow) -> Result<Self, KernelError> {
        let code = text(row, property::CODE, "account.code")?;
        let policy = int(row, property::UNIT_POLICY, "account.unit_policy")?;
        Ok(Self {
            vid: row.vid,
            name: text(row, property::NAME, "account.name")?,
            account_type: u8::try_from(int(row, property::ACCOUNT_TYPE, "account.account_type")?)
                .map_err(|_| KernelError::Corrupt("account.account_type".into()))?,
            normal_balance: u8::try_from(int(
                row,
                property::NORMAL_BALANCE,
                "account.normal_balance",
            )?)
            .map_err(|_| KernelError::Corrupt("account.normal_balance".into()))?,
            is_leaf: int(row, property::POSTING, "account.posting")? == 1,
            unit_policy: UnitPolicy::from_mirror(policy)
                .ok_or_else(|| KernelError::Corrupt(format!("account.unit_policy {policy}")))?,
            limit: BalanceLimit::decode(row)?,
            created_at: row.created_at,
            code,
        })
    }

    #[must_use]
    pub fn vid_for(book: Id128, code: &str) -> VId {
        account_vid(book, code)
    }
}

/// A `Period` vertex as the kernel reads it (plan §7.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodRow {
    pub vid: VId,
    pub calendar_id: String,
    pub code: String,
    pub fiscal_year: i32,
    pub ordinal: u16,
    pub kind: PeriodKind,
    pub start: DateDay,
    pub end: DateDay,
    pub state: PeriodState,
    pub created_at: CommitSeq,
}

pub(crate) fn kind_tag(k: PeriodKind) -> i64 {
    match k {
        PeriodKind::Normal => 0,
        PeriodKind::Adjustment => 1,
        PeriodKind::Opening => 2,
        PeriodKind::Closing => 3,
        PeriodKind::Historical => 4,
    }
}

/// A period row's `period_kind` mirror (an `Int` tag), if well formed.
pub(crate) fn kind_from_scalar(v: Option<&CanonicalScalar>) -> Option<PeriodKind> {
    match v {
        Some(CanonicalScalar::Int(t)) => kind_from_tag(*t),
        _ => None,
    }
}

fn kind_from_tag(t: i64) -> Option<PeriodKind> {
    Some(match t {
        0 => PeriodKind::Normal,
        1 => PeriodKind::Adjustment,
        2 => PeriodKind::Opening,
        3 => PeriodKind::Closing,
        4 => PeriodKind::Historical,
        _ => return None,
    })
}

impl PeriodRow {
    pub fn decode(row: &VertexRow) -> Result<Self, KernelError> {
        let state_tag = int(row, property::STATE, "period.state")?;
        let kind = int(row, property::PERIOD_KIND, "period.period_kind")?;
        Ok(Self {
            vid: row.vid,
            calendar_id: text(row, property::CALENDAR_ID, "period.calendar_id")?,
            code: text(row, property::CODE, "period.code")?,
            fiscal_year: i32::try_from(int(row, property::FISCAL_YEAR, "period.fiscal_year")?)
                .map_err(|_| KernelError::Corrupt("period.fiscal_year".into()))?,
            ordinal: u16::try_from(int(row, property::ORDINAL, "period.ordinal")?)
                .map_err(|_| KernelError::Corrupt("period.ordinal".into()))?,
            kind: kind_from_tag(kind)
                .ok_or_else(|| KernelError::Corrupt(format!("period.period_kind {kind}")))?,
            start: DateDay(
                i32::try_from(int(row, property::PERIOD_START, "period.period_start")?)
                    .map_err(|_| KernelError::Corrupt("period.period_start".into()))?,
            ),
            end: DateDay(
                i32::try_from(int(row, property::PERIOD_END, "period.period_end")?)
                    .map_err(|_| KernelError::Corrupt("period.period_end".into()))?,
            ),
            state: state_from_scalar(Some(&CanonicalScalar::Int(state_tag)))
                .ok_or_else(|| KernelError::Corrupt(format!("period.state {state_tag}")))?,
            created_at: row.created_at,
        })
    }
}

/// The period state a `state` property holds; `None` (no vertex / no
/// property) reads as `Future`, which the matrix refuses for every posting
/// class — a period that was never created admits nothing.
pub(crate) fn state_from_scalar(v: Option<&CanonicalScalar>) -> Option<PeriodState> {
    match v {
        None => Some(PeriodState::Future),
        Some(CanonicalScalar::Int(i)) => u8::try_from(*i).ok().and_then(PeriodState::from_tag),
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_identities_are_distinct_and_stable() {
        let b = Id128([1; 16]);
        assert_eq!(book_root(), book_root());
        let _ = b;
        assert_ne!(leg_vid(VId(1), 0), leg_vid(VId(1), 1));
        assert_ne!(
            edge_id(RelationId(1), VId(1), VId(2)),
            edge_id(RelationId(2), VId(1), VId(2))
        );
        assert_ne!(
            edge_id(RelationId(1), VId(1), VId(2)),
            edge_id(RelationId(1), VId(2), VId(1))
        );
        for k in [
            PeriodKind::Normal,
            PeriodKind::Adjustment,
            PeriodKind::Opening,
            PeriodKind::Closing,
            PeriodKind::Historical,
        ] {
            assert_eq!(kind_from_tag(kind_tag(k)), Some(k));
        }
        assert_eq!(state_from_scalar(None), Some(PeriodState::Future));
        assert_eq!(state_from_scalar(Some(&CanonicalScalar::Null)), None);
    }

    #[test]
    fn same_props_requires_every_key_and_value_in_order() {
        let stored = [
            (property::STATE, CanonicalScalar::Int(1)),
            (property::CLASS, CanonicalScalar::Int(2)),
        ];
        let expected = stored.clone();
        assert!(same_props(&stored, &expected));
        assert!(same_props(&[], &[]));
        // Neither side may merely be a prefix of the other.
        assert!(!same_props(&stored, &expected[..1]));
        assert!(!same_props(&stored[..1], &expected));
        let mut swapped = expected.clone();
        swapped.swap(0, 1);
        assert!(!same_props(&stored, &swapped));
        let mut value = expected.clone();
        value[1].1 = CanonicalScalar::Int(3);
        assert!(!same_props(&stored, &value));
        let mut key = expected;
        key[1].0 = property::ORDINAL;
        assert!(!same_props(&stored, &key));
    }

    /// The System principal is a durable identity (plan §5.4, §7.6): its
    /// formula `H("fa:vid:system-principal:v1" ‖ book_id)`, low 16 bytes
    /// little-endian, is pinned by a fixed vector and recomputed with the
    /// one-shot hash, so neither the domain nor the byte order can drift.
    #[test]
    fn the_system_principal_identity_is_a_fixed_vector() {
        let book = Id128([1; 16]);
        let mut input = b"fa:vid:system-principal:v1".to_vec();
        input.extend_from_slice(&book.0);
        let d = fgdb_crypto::hash(&input).0;
        let mut lo = [0u8; 16];
        lo.copy_from_slice(&d[..16]);
        assert_eq!(system_principal(book), VId(u128::from_le_bytes(lo)));
        assert_eq!(
            system_principal(book),
            VId(0x6f4a_a93f_3104_3242_239e_7d42_14fc_fd77)
        );
        assert_ne!(system_principal(book), system_principal(Id128([2; 16])));
    }
}
