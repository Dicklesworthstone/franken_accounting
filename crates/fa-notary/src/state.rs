//! Journaled accumulator states (plan §13.2, Appendix A `AccumulatorState`).
//!
//! ```text
//! AccumulatorState { schema_major: u16 (1), schema_minor: u16 (0 | 1 | 2),
//!                    book_id: [16], branch_id: [16], through_seq: u64,
//!                    leaf_count: u64, root: [32], peaks: [[32]],
//!                    prev_state_oid: Option<[32]>,
//!                    evidence_after_seq: u64 (minor >= 1),
//!                    access_after_seq: u64 (minor 2 only) }
//! oid = BLAKE3("fa:accumulator-state:v1" ‖ canonical bytes)
//! vid = low 128 bits of BLAKE3("fa:vid:accumulator-state:v1" ‖ oid)
//! ```
//!
//! Minor 0 states accumulate entries alone. A minor 1 state also
//! accumulates the evidence records created after `evidence_after_seq`
//! (bead fa-va02; [`crate::journal`]'s evidence boundary), which lies in
//! `1..=through_seq`. The evidence boundary is a
//! property of the chain, never a choice: a book's first state takes
//! [`FIRST_COMMIT`] (the substrate's first commit, which is or precedes the
//! book's genesis and records no evidence, so every evidence record is a
//! leaf), a state after a minor 0 predecessor takes that predecessor's
//! sequence, and a state after a minor 1 predecessor keeps its boundary.
//! [`verify_accumulator`] refuses any other boundary, so a key holder
//! cannot drop evidence by moving it.
//!
//! New states use minor 2 and additionally accumulate AccessEvents after
//! `access_after_seq`. Its first boundary is the first commit for a fresh
//! chain, or the last legacy state's `through_seq` on upgrade. Thereafter
//! it is immutable: changing or removing it cannot hide an already covered
//! access event. The existing evidence boundary remains unchanged, and
//! every minor 0/1 state retains its original bytes and leaf population.
//!
//! A state is a payload object: immutable, content-addressed, written by
//! the notary in its own transaction — never inside a posting transaction,
//! so there is no hot object on the write path — and it is not itself a
//! leaf. The book-root vertex's `accumulator_head` property names the latest
//! state; it moves only by compare-and-set from the `prev_state_oid` the new
//! state records, so two notaries racing from one head are a
//! first-committer-wins conflict and the chain can never fork. The pointer
//! is a projection of the chain, never more authoritative than the journal
//! the states are recomputed from ([`verify_accumulator`], FA-INV-14).
//!
//! A state is unsigned itself: the signed object is the
//! [`TransparencyCheckpoint`] journaled beside it in the same transaction,
//! one per state at a vertex derived from the state's oid, linked
//! `CHECKPOINTS` → the state. Both are recomputed by
//! [`verify_accumulator`].

use std::collections::BTreeSet;

use fa_journal::KernelError;
use fa_journal::genesis::BookContext;
use fa_journal::refusal::{Outcome, Refusal, exit};
use fa_journal::rows::{book_root, bytes, edge_id, prop};
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ControlKind, ControlPayload, DecodeError, EncodeError, EntryClass, EntryOrigin, Id128, Oid,
    Reader, Writer, entry_vid,
};
use fgdb::{Database, QueryError, VertexRow, WriteBatch, WriteMismatchPolicy, WriteTxnError};
use fgdb_crypto::Hasher;
use fgdb_delta_types::{DeltaRow, ElementId};
use fgdb_gql::{GqlParameters, GqlQueryPolicy};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::checkpoint::{
    CheckpointBody, SignError, TransparencyCheckpoint, checkpoint_oid, checkpoint_vid,
};
use crate::journal::{Journal, JournalReadWork, Leaf, LeafKinds, Record, protected_record_row};
use crate::scope::{ScopeRequest, checkpoint_scope_root};
use crate::sign::CheckpointSigner;
use crate::totals::TotalsFold;
use crate::tree::Digest;
use crate::{Statement, code};

pub const STATE_OID_DOMAIN: &[u8] = b"fa:accumulator-state:v1";
pub const STATE_VID_DOMAIN: &[u8] = b"fa:vid:accumulator-state:v1";
pub const STATE_SCHEMA_MAJOR: u16 = 1;
/// States that accumulate entries alone.
pub const STATE_SCHEMA_MINOR: u16 = 0;
/// States that also accumulate evidence records after a recorded boundary.
pub const STATE_SCHEMA_MINOR_BOUNDARY: u16 = 1;
/// States that additionally accumulate AccessEvents after their own boundary.
pub const STATE_SCHEMA_MINOR_ACCESS: u16 = 2;
/// The substrate's first commit (an empty database's frontier is 0): the
/// evidence boundary of a book's first state. No commit at or before a
/// book's genesis records evidence, so the state accumulates all of it.
pub const FIRST_COMMIT: CommitSeq = CommitSeq(1);
/// One peak per bit of a `u64` leaf count.
const MAX_PEAKS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccumulatorState {
    pub book_id: Id128,
    pub branch_id: Id128,
    /// The prefix covers entries and the evidence/access records admitted
    /// by their respective boundaries at or before this sequence.
    pub through_seq: CommitSeq,
    pub leaf_count: u64,
    pub root: Digest,
    /// Largest (leftmost) first; they bag right to left to `root`.
    pub peaks: Vec<Digest>,
    pub prev_state_oid: Option<Oid>,
    /// The evidence boundary: `None` for a minor 0 state (entries alone),
    /// otherwise the commit after which evidence records are leaves.
    pub evidence_after: Option<CommitSeq>,
    /// The AccessEvent boundary, absent in legacy minor 0/1 states.
    pub access_after: Option<CommitSeq>,
}

impl AccumulatorState {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let minor = match (self.evidence_after, self.access_after) {
            (_, Some(_)) => STATE_SCHEMA_MINOR_ACCESS,
            (Some(_), None) => STATE_SCHEMA_MINOR_BOUNDARY,
            (None, None) => STATE_SCHEMA_MINOR,
        };
        let mut w = Writer::with_capacity(136 + 32 * self.peaks.len());
        w.u16(STATE_SCHEMA_MAJOR)
            .u16(minor)
            .fixed(&self.book_id.0)
            .fixed(&self.branch_id.0)
            .u64(self.through_seq.0)
            .u64(self.leaf_count)
            .fixed(&self.root)
            .list(&self.peaks, |w, p| {
                w.fixed(p);
            })
            .opt(self.prev_state_oid.as_ref(), |w, o| {
                w.fixed(&o.0);
            });
        if minor >= STATE_SCHEMA_MINOR_BOUNDARY {
            // As with the legacy encoder, malformed fields remain encodable
            // for planted controls but cannot pass either decoder.
            w.u64(self.evidence_after.map_or(0, |boundary| boundary.0));
        }
        if let Some(boundary) = self.access_after {
            w.u64(boundary.0);
        }
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.u16("state.schema_major")? != STATE_SCHEMA_MAJOR {
            return Err(r.invalid("state.schema_major"));
        }
        let minor = r.u16("state.schema_minor")?;
        if minor > STATE_SCHEMA_MINOR_ACCESS {
            return Err(r.invalid("state.schema_minor"));
        }
        let mut state = Self {
            book_id: Id128(r.fixed("state.book_id")?),
            branch_id: Id128(r.fixed("state.branch_id")?),
            through_seq: CommitSeq(r.u64("state.through_seq")?),
            leaf_count: r.u64("state.leaf_count")?,
            root: r.fixed("state.root")?,
            peaks: r.list(MAX_PEAKS, "state.peaks", |r| r.fixed("state.peak"))?,
            prev_state_oid: r.opt("state.prev_state_oid", |r| {
                r.fixed("state.prev_state_oid").map(Oid)
            })?,
            evidence_after: None,
            access_after: None,
        };
        if minor >= STATE_SCHEMA_MINOR_BOUNDARY {
            let boundary = r.u64("state.evidence_after_seq")?;
            if boundary == 0 || boundary > state.through_seq.0 {
                return Err(r.invalid("state.evidence_after_seq"));
            }
            state.evidence_after = Some(CommitSeq(boundary));
        }
        if minor == STATE_SCHEMA_MINOR_ACCESS {
            let boundary = r.u64("state.access_after_seq")?;
            if boundary == 0
                || boundary > state.through_seq.0
                || state
                    .evidence_after
                    .is_none_or(|evidence| boundary < evidence.0)
            {
                return Err(r.invalid("state.access_after_seq"));
            }
            state.access_after = Some(CommitSeq(boundary));
        }
        r.finish()?;
        Ok(state)
    }

    pub fn oid(&self) -> Result<Oid, EncodeError> {
        Ok(state_oid(&self.canonical_bytes()?))
    }

    #[must_use]
    pub fn statement(&self) -> Statement {
        Statement {
            book_id: self.book_id,
            branch_id: self.branch_id,
            through_seq: self.through_seq,
            leaf_count: self.leaf_count,
            root: self.root,
        }
    }

    /// The state that commits `journal` after `prev`, with the journal's
    /// evidence and access boundaries.
    #[must_use]
    pub fn of_journal(journal: &Journal, prev_state_oid: Option<Oid>) -> Self {
        Self {
            book_id: journal.book_id,
            branch_id: journal.branch_id,
            through_seq: journal.through_seq,
            leaf_count: journal.len(),
            root: journal.root(),
            peaks: journal.peaks(),
            prev_state_oid,
            evidence_after: journal.evidence_after,
            access_after: journal.access_after,
        }
    }

    /// The evidence boundary of the state that follows this one on the
    /// chain: this state's own, or, after an entries-only state, its
    /// sequence (so the successor still extends it).
    #[must_use]
    pub fn successor_boundary(&self) -> CommitSeq {
        self.evidence_after.unwrap_or(self.through_seq)
    }
}

#[must_use]
pub fn state_oid(canonical_bytes: &[u8]) -> Oid {
    let mut h = Hasher::new();
    h.update(STATE_OID_DOMAIN);
    h.update(canonical_bytes);
    Oid(h.finalize().0)
}

#[must_use]
pub fn state_vid(oid: &Oid) -> VId {
    let mut h = Hasher::new();
    h.update(STATE_VID_DOMAIN);
    h.update(&oid.0);
    let d = h.finalize();
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d.0[..16]);
    VId(u128::from_le_bytes(lo))
}

/// A state as stored: its object, oid, vertex, and creating commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredState {
    pub oid: Oid,
    pub vid: VId,
    pub recorded_at: CommitSeq,
    pub state: AccumulatorState,
    /// The canonical bytes, for outsiders (`fa_verify::verify_state`).
    pub bytes: Vec<u8>,
}

fn oid_scalar(oid: &Oid) -> Result<CanonicalScalar, KernelError> {
    CanonicalScalar::bytes(oid.0.to_vec()).map_err(|_| KernelError::Scalar("accumulator oid"))
}

/// The head pointer a book-root row holds: `None` before the first state.
fn head_of(row: &VertexRow) -> Result<Option<Oid>, KernelError> {
    match prop(row, property::ACCUMULATOR_HEAD) {
        None => Ok(None),
        Some(CanonicalScalar::Bytes(b)) => b
            .as_slice()
            .try_into()
            .map(|raw: [u8; 32]| Some(Oid(raw)))
            .map_err(|_| KernelError::Corrupt("accumulator_head is not a 32-byte oid".into())),
        Some(other) => Err(KernelError::Corrupt(format!(
            "accumulator_head is not bytes: {other:?}"
        ))),
    }
}

/// Decode a state vertex and check it is the object its oid names.
fn stored(row: &VertexRow, oid: &Oid) -> Result<StoredState, KernelError> {
    if !row.labels.contains(&label::ACCUMULATOR_STATE) {
        return Err(KernelError::Corrupt(format!(
            "vertex {:032x} named by an accumulator oid is not an AccumulatorState",
            row.vid.0
        )));
    }
    let payload = bytes(row, property::FA_PAYLOAD, "accumulator_state.payload")?;
    if state_oid(&payload) != *oid {
        return Err(KernelError::Corrupt(format!(
            "accumulator state {:032x} does not hash to its oid",
            row.vid.0
        )));
    }
    let state = AccumulatorState::decode(&payload)
        .map_err(|e| KernelError::Corrupt(format!("accumulator state: {e}")))?;
    Ok(StoredState {
        oid: *oid,
        vid: row.vid,
        recorded_at: row.created_at,
        state,
        bytes: payload,
    })
}

fn load<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    oid: &Oid,
    at: CommitSeq,
) -> Result<StoredState, KernelError> {
    let row = fa_journal::op_witness::vertex_at(db, state_vid(oid), at)?.ok_or_else(|| {
        KernelError::Corrupt(format!(
            "accumulator state {} is named but absent",
            hex(&oid.0)
        ))
    })?;
    stored(&row, oid)
}

/// A checkpoint as stored: its object, oid, vertex, and canonical bytes
/// (for outsiders: `fa_verify::verify_checkpoint`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredCheckpoint {
    pub oid: Oid,
    pub vid: VId,
    pub checkpoint: TransparencyCheckpoint,
    pub bytes: Vec<u8>,
}

const CHAIN_COMMITMENT_READ: &str =
    "MATCH (n:Book) FOR SYSTEM_TIME AS OF SEQ $at WHERE n.base_unit = 0 RETURN n LIMIT 1";

const fn chain_commitment_policy() -> GqlQueryPolicy {
    // The indexed equality predicate on `Book.base_unit` resolves via
    // `fgdb`'s persistent property index in O(log P) touching at most the
    // single Book root vertex, independent of journal size.
    GqlQueryPolicy::new(1 << 16, 1, 1 << 22, 1 << 20)
}

fn chain_commitment_error(at: CommitSeq, error: QueryError) -> KernelError {
    use fgdb::GqlError;
    use fgdb_gql::{GqlQueryError, GraphAggregateError};

    match error {
        QueryError::Refused { source, .. } => chain_commitment_error(at, *source),
        QueryError::Read(e)
        | QueryError::Pattern(GqlQueryError::Source(GqlError::Read(e)))
        | QueryError::Aggregate(GqlQueryError::Source(GraphAggregateError::Source(
            GqlError::Read(e),
        ))) => KernelError::Read(e),
        QueryError::Pattern(GqlQueryError::Interrupted(cancel))
        | QueryError::Aggregate(GqlQueryError::Interrupted(cancel))
        | QueryError::Set(GqlQueryError::Interrupted(cancel)) => {
            KernelError::Txn(WriteTxnError::Interrupted(cancel))
        }
        other => KernelError::Corrupt(format!("the chain-commitment read at {}: {other:?}", at.0)),
    }
}

fn chain_commitment_certified_with_policy<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    at: CommitSeq,
    policy: GqlQueryPolicy,
) -> Result<Digest, KernelError> {
    let params = GqlParameters::new().with_uint64("at", at.0).map_err(|e| {
        KernelError::Corrupt(format!("the chain-commitment read at {}: {e:?}", at.0))
    })?;
    match db.execute_certified(
        &ctx.query(),
        CHAIN_COMMITMENT_READ,
        &params,
        book.symbols.clone(),
        policy,
    ) {
        Ok((_, certificate)) => Ok(certificate.snapshot_identity.0),
        Err(error) => Err(chain_commitment_error(at, error)),
    }
}

/// The substrate's chain commitment at `at`: the Chronicle marker-chain
/// hash a certified read at that sequence names (`snapshot_identity`).
/// Chronicle assigns that chain hash as the committed marker's object ID.
/// Read the exact retained marker without running a graph scan. Origin
/// and unloaded/retired windows fall back to an indexed certified read
/// whose work stays constant regardless of book size.
fn chain_commitment<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    at: CommitSeq,
) -> Result<Digest, KernelError> {
    ctx.query()
        .checkpoint()
        .map_err(WriteTxnError::Interrupted)?;
    match fa_journal::rows::marker_at(db, at) {
        Ok(Some(marker)) => return Ok(marker.marker_oid.0),
        Ok(None) | Err(KernelError::Read(fgdb::ReadError::DeltaCursorRetired { .. })) => {}
        Err(error) => return Err(error),
    }
    chain_commitment_certified_with_policy(db, ctx, book, at, chain_commitment_policy())
}

/// Derived facts about the verified leaves of the last publication. Reuse
/// requires the same marker and an audited suffix, just like the carried tree.
/// The signed `TimeEvidence` reference is the complete Entry envelope's content
/// digest, not its mutable root mirror or a caller-supplied clock reading; an
/// uncorroborated observation stays uncorroborated and must not be replaced by
/// an older, more favorable observation.
#[derive(Clone, Copy, Debug)]
struct PrefixSummary {
    leaves: usize,
    kinds: LeafKinds,
    scope_root: Digest,
    latest_time: Option<Oid>,
    latest_witness_policy: Option<Oid>,
}

impl PrefixSummary {
    fn derive(
        journal: &Journal,
        previous: Option<Self>,
        bind_time: bool,
        work: &mut AccumulatorReadWork,
    ) -> Result<Self, KernelError> {
        let suffix = &journal.leaves[previous.map_or(0, |p| p.leaves)..];
        let mut kinds = previous.map_or_else(LeafKinds::default, |p| p.kinds);
        let mut latest_time = previous.and_then(|p| p.latest_time);
        let mut latest_witness_policy = previous.and_then(|p| p.latest_witness_policy);
        let mut new_scope_tuples = false;
        for leaf in suffix {
            kinds.observe(&leaf.envelope);
            new_scope_tuples |=
                leaf.envelope.effective_day.is_some() && !leaf.envelope.account_vids.is_empty();
            // Inspect every new entry: a TimeTick or WitnessPolicy under the wrong
            // class must not be skipped, and a later valid control cannot mask a bad one.
            if bind_time && leaf.envelope.is_entry() {
                work.publication_time_entries = work.publication_time_entries.saturating_add(1);
                let (time_oid, policy_oid) = inspect_entry_leaf(journal, leaf)?;
                if let Some(oid) = time_oid {
                    latest_time = Some(oid);
                }
                if let Some(oid) = policy_oid {
                    latest_witness_policy = Some(oid);
                }
            } else if leaf.envelope.is_entry()
                && leaf.envelope.class == EntryClass::POLICY_CONTROL
                && let Some(oid) = leaf_witness_policy(journal, leaf)?
            {
                latest_witness_policy = Some(oid);
            }
        }
        let scope_root = match previous {
            Some(p) if !new_scope_tuples => p.scope_root,
            _ => {
                work.publication_scope_rebuilds += 1;
                checkpoint_scope_root(journal.book_id, journal.branch_id, &journal.leaves)
            }
        };
        Ok(Self {
            leaves: journal.leaves.len(),
            kinds,
            scope_root,
            latest_time,
            latest_witness_policy,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn checkpoint<V: asupersync::fs::Vfs + Clone>(
        &self,
        db: &Database<V>,
        ctx: &PurposeContexts,
        book: &BookContext,
        journal: &Journal,
        state_oid: &Oid,
        totals_index_root: Option<Digest>,
        signer: &dyn CheckpointSigner,
    ) -> Result<TransparencyCheckpoint, KernelError> {
        sign_checkpoint(
            CheckpointBody {
                statement: journal.statement(),
                state_oid: *state_oid,
                scope_index_root: self.scope_root,
                substrate_chain_commitment: chain_commitment(db, ctx, book, journal.through_seq)?,
                witness_policy_oid: self.latest_witness_policy,
                time_evidence_oid: self.latest_time,
                totals_index_root,
            },
            signer,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_totals_root_for_leaves<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    book_id: Id128,
    branch_id: Id128,
    through_seq: CommitSeq,
    journal_root: &Digest,
    leaves: &[Leaf],
    k_book: &[u8; 32],
) -> Outcome<Digest> {
    match totals_fold(db, book, through_seq, leaves, None)? {
        Ok(fold) => totals_root(&fold, book_id, branch_id, through_seq, journal_root, k_book),
        Err(refusal) => Ok(Err(refusal)),
    }
}

/// The totals counted over `leaves`: `carried` with the entries that are new,
/// or a complete reading when nothing is carried or it no longer holds.
fn totals_fold<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    through_seq: CommitSeq,
    leaves: &[Leaf],
    carried: Option<TotalsFold>,
) -> Outcome<TotalsFold> {
    let advanced = match carried {
        Some(fold) => fold.advance(db, through_seq, leaves),
        None => Ok(None),
    };
    totals_outcome(advanced.and_then(|fold| match fold {
        Some(fold) => Ok(fold),
        None => TotalsFold::read(db, book, through_seq, leaves),
    }))
}

fn totals_root(
    fold: &TotalsFold,
    book_id: Id128,
    branch_id: Id128,
    through_seq: CommitSeq,
    journal_root: &Digest,
    k_book: &[u8; 32],
) -> Outcome<Digest> {
    totals_outcome(
        fold.index(
            k_book,
            book_id,
            branch_id,
            through_seq.0,
            journal_root,
            crate::totals::TOTALS_FOLD_VERSION,
        )
        .map(|index| index.root()),
    )
}

fn totals_outcome<T>(result: Result<T, crate::totals::TotalsProofError>) -> Outcome<T> {
    match result {
        Ok(value) => Ok(Ok(value)),
        Err(crate::totals::TotalsProofError::Overflow(msg)) => Ok(Err(Refusal::new(
            code::TOTALS_OVERFLOW,
            exit::REFUSAL,
            msg,
            "fa-r8zg.55 (totals arithmetic and scale lifting must not overflow)",
            "inspect unit scale evolution and account balances before checkpointing",
        ))),
        Err(
            crate::totals::TotalsProofError::Kernel(msg)
            | crate::totals::TotalsProofError::Encoding(msg),
        ) => Err(KernelError::Corrupt(msg)),
        Err(other) => Err(KernelError::Corrupt(other.to_string())),
    }
}

fn inspect_entry_leaf(
    journal: &Journal,
    leaf: &Leaf,
) -> Result<(Option<Oid>, Option<Oid>), KernelError> {
    let Some(Record::Entry(entry)) = leaf.authenticated_record()? else {
        return Err(KernelError::Corrupt(
            "checkpoint entry leaf is not its authenticated journal record".into(),
        ));
    };
    let time_oid = leaf_time_evidence_from_entry(journal, leaf, &entry)?;
    let policy_oid = leaf_witness_policy_from_entry(journal, leaf, &entry)?;
    Ok((time_oid, policy_oid))
}

fn leaf_witness_policy(journal: &Journal, leaf: &Leaf) -> Result<Option<Oid>, KernelError> {
    let Some(Record::Entry(entry)) = leaf.authenticated_record()? else {
        return Err(KernelError::Corrupt(
            "checkpoint WitnessPolicy is not its authenticated journal leaf".into(),
        ));
    };
    leaf_witness_policy_from_entry(journal, leaf, &entry)
}

fn leaf_witness_policy_from_entry(
    journal: &Journal,
    leaf: &Leaf,
    entry: &fa_model::Entry,
) -> Result<Option<Oid>, KernelError> {
    let proposal = &entry.proposal;
    let is_witness_policy = matches!(
        proposal.control,
        Some(ControlPayload::SchemaChange {
            kind: fa_journal::SCHEMA_CHANGE_WITNESS_POLICY,
            ..
        })
    );
    if !is_witness_policy {
        return Ok(None);
    }
    if proposal.class != EntryClass::POLICY_CONTROL {
        return Err(KernelError::Corrupt(
            "checkpoint WitnessPolicy class differs from its PolicyControl payload".into(),
        ));
    }
    let Some(ControlPayload::SchemaChange {
        kind: fa_journal::SCHEMA_CHANGE_WITNESS_POLICY,
        canonical_bytes,
    }) = &proposal.control
    else {
        return Ok(None);
    };
    let record = fa_journal::WitnessPolicyRecord::decode(canonical_bytes).map_err(|_| {
        KernelError::Corrupt("checkpoint WitnessPolicy payload failed canonical decode".into())
    })?;
    let digest = record.policy_digest()?;
    let expected_vid = fa_journal::witness_policy_slot_vid(journal.book_id, record.generation);
    if proposal.book_id != journal.book_id
        || proposal.branch_id != journal.branch_id
        || record.book_id != journal.book_id
        || record.branch_id != journal.branch_id
        || leaf.envelope.commit_seq > journal.through_seq
        || leaf.vid != expected_vid
        || !matches!(
            proposal.origin,
            EntryOrigin::Control {
                control_kind: ControlKind::POLICY_ACTIVATION,
                spec_body_digest,
            } if spec_body_digest == digest
        )
    {
        return Err(KernelError::Corrupt(
            "checkpoint WitnessPolicy identity, coordinate or origin differs from its policy"
                .into(),
        ));
    }
    Ok(Some(Oid(digest)))
}

fn leaf_time_evidence_from_entry(
    journal: &Journal,
    leaf: &Leaf,
    entry: &fa_model::Entry,
) -> Result<Option<Oid>, KernelError> {
    let proposal = &entry.proposal;
    let is_tick = matches!(proposal.control, Some(ControlPayload::TimeTick { .. }));
    if proposal.class != EntryClass::TIME_CONTROL && !is_tick {
        return Ok(None);
    }
    if proposal.class != EntryClass::TIME_CONTROL {
        return Err(KernelError::Corrupt(
            "checkpoint TimeEvidence class differs from its TimeTick payload".into(),
        ));
    }
    let Some(ControlPayload::TimeTick {
        observed_utc_ns,
        source:
            fa_journal::sweep::SOURCE_DAEMON_CLOCK
            | fa_journal::sweep::SOURCE_COMMAND_CLOCK
            | fa_journal::sweep::SOURCE_CONFIRMED_CLOCK,
        ..
    }) = proposal.control
    else {
        return Err(KernelError::Corrupt(
            "checkpoint TimeEvidence is not an admitted TimeTick".into(),
        ));
    };
    if proposal.book_id != journal.book_id
        || proposal.branch_id != journal.branch_id
        || leaf.envelope.commit_seq > journal.through_seq
        || leaf.vid
            != entry_vid(
                journal.book_id,
                &proposal.principal_ref.0.to_le_bytes(),
                &proposal.idempotency_key,
            )
        || !matches!(
            proposal.origin,
            EntryOrigin::Control { control_kind: ControlKind::TIME_TICK, spec_body_digest }
                if spec_body_digest == fgdb_crypto::hash(&observed_utc_ns.to_le_bytes()).0
        )
    {
        return Err(KernelError::Corrupt(
            "checkpoint TimeEvidence identity, coordinate or origin differs from its tick".into(),
        ));
    }
    Ok(Some(Oid(entry.entry_digest)))
}

/// The checkpoint the journal prefix of `state` (journaled as `state_oid`)
/// and the book's signer reproduce. Historical checkpoints without a time
/// binding keep their exact bytes. New checkpoints always bind the prefix's
/// latest TimeEvidence when one exists; declared bindings are re-derived.
#[allow(clippy::too_many_arguments)]
fn expected_checkpoint<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    journal: &Journal,
    state_oid: &Oid,
    bind_time_evidence: bool,
    totals_index_root: Option<Digest>,
    signer: &dyn CheckpointSigner,
) -> Result<TransparencyCheckpoint, KernelError> {
    PrefixSummary::derive(
        journal,
        None,
        bind_time_evidence,
        &mut AccumulatorReadWork::default(),
    )?
    .checkpoint(db, ctx, book, journal, state_oid, totals_index_root, signer)
}

fn sign_checkpoint(
    body: CheckpointBody,
    signer: &dyn CheckpointSigner,
) -> Result<TransparencyCheckpoint, KernelError> {
    TransparencyCheckpoint::sign(body, &[signer]).map_err(|e| match e {
        SignError::Encode(e) => KernelError::Model(fa_model::EntryError::Encode(e)),
        // Unreachable for a key derived from BookKeys (a clamped scalar
        // times the base point has order L); a foreign signer with an
        // untrustable key is a configuration fault, never a signature.
        SignError::UntrustableKey { .. } | SignError::Full => KernelError::Corrupt(e.to_string()),
    })
}

/// The checkpoint vertex of `state_oid` as stored at `at`, or a finding:
/// absent, mislabeled, not hashing to the oid it records, or undecodable.
fn load_checkpoint<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    state_oid: &Oid,
    at: CommitSeq,
) -> Result<Result<StoredCheckpoint, String>, KernelError> {
    let vid = checkpoint_vid(state_oid);
    let Some(row) = fa_journal::op_witness::vertex_at(db, vid, at)? else {
        return Ok(Err(format!(
            "the state {} has no checkpoint",
            hex(&state_oid.0)
        )));
    };
    if !row.labels.contains(&label::TRANSPARENCY_CHECKPOINT) {
        return Ok(Err(format!(
            "vertex {:032x} at the checkpoint id is not a TransparencyCheckpoint",
            vid.0
        )));
    }
    let payload = bytes(&row, property::FA_PAYLOAD, "checkpoint.payload")?;
    let oid = checkpoint_oid(&payload);
    match prop(&row, property::FA_DIGEST) {
        Some(CanonicalScalar::Bytes(d)) if d.as_slice() == oid.0 => {}
        _ => {
            return Ok(Err(format!(
                "checkpoint {:032x} does not hash to the digest it records",
                vid.0
            )));
        }
    }
    match TransparencyCheckpoint::decode(&payload) {
        Ok(checkpoint) => Ok(Ok(StoredCheckpoint {
            oid,
            vid,
            checkpoint,
            bytes: payload,
        })),
        Err(e) => Ok(Err(format!("checkpoint {:032x}: {e}", vid.0))),
    }
}

/// Compare the full checkpoint body at the original publication to a witness's
/// retained body. The caller verifies the chain and selects the ancestor first.
pub fn matches_published_body<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    state: &StoredState,
    body: &CheckpointBody,
) -> Result<bool, KernelError> {
    Ok(matches!(
        load_checkpoint(db, &state.oid, state.recorded_at)?,
        Ok(published) if published.checkpoint.body == *body
    ))
}

/// A checkpoint is published beside its state once. In particular, accepting
/// historical unbound checkpoints must not let a later rewrite masquerade as
/// that old form by stripping a TimeEvidence reference and re-signing it.
fn load_unchanged_checkpoint<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    state: &StoredState,
    at: CommitSeq,
) -> Result<Result<StoredCheckpoint, String>, KernelError> {
    let current = match load_checkpoint(db, &state.oid, at)? {
        Ok(checkpoint) => checkpoint,
        Err(finding) => return Ok(Err(finding)),
    };
    let published = match load_checkpoint(db, &state.oid, state.recorded_at)? {
        Ok(checkpoint) => checkpoint,
        Err(finding) => {
            return Ok(Err(format!(
                "the checkpoint was not published beside its state: {finding}"
            )));
        }
    };
    if current != published {
        return Ok(Err(format!(
            "the checkpoint is not what was originally published at sequence {}",
            state.recorded_at.0
        )));
    }
    Ok(Ok(current))
}

/// The refusal for a checkpoint the journal and the book's key do not
/// reproduce.
fn checkpoint_invalid(message: String) -> Refusal {
    Refusal::new(
        code::CHECKPOINT_INVALID,
        exit::VERIFICATION,
        message,
        "FA-INV-14 (a checkpoint is recomputed from the journal prefix and the book's key)",
        "run `fa verify accumulator` and preserve the store for investigation; no proof is issued against it",
    )
}

/// The stored checkpoint of the journaled `state`, after checking that its
/// original publication remains unchanged and recomputing it — statement,
/// scope-index root, chain commitment, declared TimeEvidence, and signature
/// (Ed25519 is deterministic) — byte for byte. Refused (FA-REF-127, exit 8)
/// when the store holds anything else.
pub fn stored_checkpoint<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    state: &StoredState,
    signer: &dyn CheckpointSigner,
) -> Outcome<StoredCheckpoint> {
    stored_checkpoint_with_totals(db, ctx, book, state, signer, None)
}

/// [`stored_checkpoint`] with optional book totals key `K_book` (`fa-r8zg.55`),
/// required to recompute minor-1 checkpoints that commit `totals_index_root`.
pub fn stored_checkpoint_with_totals<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    state: &StoredState,
    signer: &dyn CheckpointSigner,
    totals_key: Option<&[u8; 32]>,
) -> Outcome<StoredCheckpoint> {
    let journal = match supported(db, book, &state.state)? {
        Ok(j) => j,
        Err(r) => return Ok(Err(r)),
    };
    checkpoint_for_journal(db, ctx, book, state, signer, &journal, totals_key)
}

/// Reuse only a journal already supported for this exact state inside the
/// current call. This helper is private so an arbitrary caller-built Journal
/// cannot stand in for native support and immutability checks.
fn checkpoint_for_journal<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    state: &StoredState,
    signer: &dyn CheckpointSigner,
    journal: &Journal,
    totals_key: Option<&[u8; 32]>,
) -> Outcome<StoredCheckpoint> {
    let stored = match load_unchanged_checkpoint(db, state, db.frontier()?)? {
        Ok(s) => s,
        Err(finding) => return Ok(Err(checkpoint_invalid(finding))),
    };
    let expected_totals_root = if stored.checkpoint.body.totals_index_root.is_some() {
        let Some(k_book) = totals_key else {
            return Ok(Err(checkpoint_invalid(
                "the checkpoint commits a totals_index_root, which requires the book's totals key to recompute"
                    .to_string(),
            )));
        };
        match compute_totals_root_for_leaves(
            db,
            book,
            journal.book_id,
            journal.branch_id,
            journal.through_seq,
            &journal.root(),
            &journal.leaves,
            k_book,
        )? {
            Ok(root) => Some(root),
            Err(refusal) => return Ok(Err(refusal)),
        }
    } else {
        None
    };
    let expected = expected_checkpoint(
        db,
        ctx,
        book,
        journal,
        &state.oid,
        stored.checkpoint.body.time_evidence_oid.is_some(),
        expected_totals_root,
        signer,
    )?;
    if stored.checkpoint != expected {
        return Ok(Err(checkpoint_invalid(format!(
            "the checkpoint of the state through {} is not what the journal and the book's key reproduce",
            state.state.through_seq.0
        ))));
    }
    Ok(Ok(stored))
}

/// The latest journaled state as known at `known_at` (default: head).
pub fn latest<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    known_at: Option<CommitSeq>,
) -> Result<Option<StoredState>, KernelError> {
    let at = known_at.unwrap_or(db.frontier()?);
    let root = fa_journal::op_witness::vertex_at(db, book_root(), at)?
        .ok_or_else(|| KernelError::Corrupt("the book root vertex is missing".into()))?;
    match head_of(&root)? {
        None => Ok(None),
        Some(oid) => load(db, &oid, at).map(Some),
    }
}

/// Every journaled state as known at `known_at` (default: head), newest
/// first, following `prev_state_oid` links. A link that cannot be followed
/// is an error here; [`verify_accumulator`] reports it as a finding instead.
pub fn chain<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    known_at: Option<CommitSeq>,
) -> Result<Vec<StoredState>, KernelError> {
    let frontier = db.frontier()?;
    match walk(db, known_at.map_or(frontier, |at| at.min(frontier)))? {
        (states, None) => Ok(states),
        (_, Some(broken)) => Err(KernelError::Corrupt(broken)),
    }
}

/// Follow the chain from the head at `at`, newest first. Content faults —
/// a malformed head pointer, a named state that is absent, mislabeled,
/// undecodable or not hashing to its oid, a cycle — end the walk with the
/// fault named; substrate read failures are errors.
fn walk<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    at: CommitSeq,
) -> Result<(Vec<StoredState>, Option<String>), KernelError> {
    fn content(e: KernelError) -> Result<String, KernelError> {
        match e {
            KernelError::Corrupt(why) => Ok(why),
            other => Err(other),
        }
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let root = fa_journal::op_witness::vertex_at(db, book_root(), at)?
        .ok_or_else(|| KernelError::Corrupt("the book root vertex is missing".into()))?;
    let mut next = match head_of(&root) {
        Ok(head) => head,
        Err(e) => return Ok((out, Some(content(e)?))),
    };
    while let Some(oid) = next {
        if !seen.insert(oid) {
            return Ok((out, Some("the accumulator chain has a cycle".into())));
        }
        match load(db, &oid, at) {
            Ok(s) => {
                next = s.state.prev_state_oid;
                out.push(s);
            }
            Err(e) => return Ok((out, Some(content(e)?))),
        }
    }
    Ok((out, None))
}

/// The refusal for an accumulator chain the journal does not support.
fn drift(message: String) -> Refusal {
    Refusal::new(
        code::ACCUMULATOR_DRIFT,
        exit::VERIFICATION,
        message,
        "FA-INV-14 (each AccumulatorState extends the previous)",
        "run `fa verify accumulator` and preserve the store for investigation; do not checkpoint over it",
    )
}

/// A published state and the signed checkpoint beside it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpointed {
    pub stored: StoredState,
    pub checkpoint: StoredCheckpoint,
    /// The new state's leaves by record kind.
    pub leaf_kinds: LeafKinds,
    /// Why the checkpoint commits no `totals_index_root` although the book's
    /// totals key was given: the account whose amounts the index cannot hold.
    pub totals_omitted: Option<String>,
}

/// The evidence boundary of a book's state given its predecessor on the
/// chain (module docs): [`FIRST_COMMIT`] for the first state, otherwise
/// [`AccumulatorState::successor_boundary`].
#[must_use]
pub fn chained_boundary(prev: Option<&AccumulatorState>) -> CommitSeq {
    prev.map_or(FIRST_COMMIT, AccumulatorState::successor_boundary)
}

/// The AccessEvent boundary follows the same append-only law, independently
/// of older evidence coverage. A legacy checkpoint excludes AccessEvents
/// through its complete prefix; its successor starts coverage after that
/// prefix without changing any already signed leaf.
#[must_use]
pub fn chained_access_boundary(prev: Option<&AccumulatorState>) -> CommitSeq {
    prev.map_or(FIRST_COMMIT, |state| {
        state.access_after.unwrap_or(state.through_seq)
    })
}

/// Disposable handle-owned accumulator state carried across sequential
/// checkpoints on a resident book (`fa-0hs4.6`, `fa-u3zf`). Bound to `db`'s
/// Chronicle marker for the signed publication immediately after its covered
/// prefix. Reuse requires a gap-free `delta_since` suffix with no changes
/// to protected vertices. The literal path handles a missing or invalid memo.
#[derive(Clone, Debug, Default)]
pub struct CarriedAccumulator {
    state: Option<CarriedState>,
}

impl CarriedAccumulator {
    /// Earliest retained delta the last publication may need on the next
    /// checkpoint. The writer still reads the actual head inside its transaction.
    #[must_use]
    pub fn history_floor_hint(&self) -> Option<CommitSeq> {
        self.state.as_ref().map(|state| state.through_seq)
    }
}

#[derive(Clone, Debug)]
struct CarriedState {
    book_id: Id128,
    through_seq: CommitSeq,
    publication: fgdb_types::MarkerRef,
    state_oid: Oid,
    signer_public_key: [u8; 32],
    totals_key: Option<[u8; 32]>,
    journal: Journal,
    protected: BTreeSet<VId>,
    summary: PrefixSummary,
    /// What the totals index counted of `journal`, for a checkpoint that
    /// commits its root.
    totals: Option<TotalsFold>,
}

/// Recompute the accumulator over the whole journal at the head and journal
/// it as the next `AccumulatorState` with its `TransparencyCheckpoint`
/// signed by `signer`, after checking that the journal still extends the
/// previous state and reproduces its checkpoint (a rewritten history or a
/// forged checkpoint is refused with exit 8, never papered over). The new
/// state accumulates evidence and access records after the boundaries its
/// chain implies ([`chained_boundary`], [`chained_access_boundary`]).
pub async fn checkpoint<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
) -> Outcome<Checkpointed> {
    checkpoint_counted(db, ctx, book, signer)
        .await
        .map(|(res, _)| res)
}

/// [`checkpoint`] producing a minor-1 checkpoint committing `totals_index_root`
/// derived from `k_book` (`fa-r8zg.55`). Older minor-0 predecessors still
/// recompute byte-for-byte.
pub async fn checkpoint_with_totals<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
    k_book: &[u8; 32],
) -> Outcome<Checkpointed> {
    checkpoint_with_totals_counted(db, ctx, book, signer, k_book)
        .await
        .map(|(res, _)| res)
}

/// [`checkpoint_with_totals`] together with its native journal observation census.
pub async fn checkpoint_with_totals_counted<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
    k_book: &[u8; 32],
) -> Result<(Result<Checkpointed, Refusal>, AccumulatorReadWork), KernelError> {
    checkpoint_inner(db, ctx, book, signer, None, Some(k_book)).await
}

/// [`checkpoint`] using a handle-owned [`CarriedAccumulator`] memo when the
/// committed suffix since the last verified checkpoint is gap-free and
/// mutation-free, avoiding a full-book `vertices_at` scan on resident handles
/// (`fa-0hs4.6`, `fa-u3zf`). Any missing history, tamper, or boundary change
/// falls back transparently to the full literal path.
pub async fn checkpoint_carried<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
    memo: &mut CarriedAccumulator,
) -> Outcome<Checkpointed> {
    checkpoint_carried_counted(db, ctx, book, signer, memo)
        .await
        .map(|(res, _)| res)
}

/// [`checkpoint_carried`] producing a minor-1 checkpoint committing
/// `totals_index_root` derived from `k_book` (`fa-r8zg.55`).
pub async fn checkpoint_carried_with_totals<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
    memo: &mut CarriedAccumulator,
    k_book: &[u8; 32],
) -> Outcome<Checkpointed> {
    checkpoint_carried_with_totals_counted(db, ctx, book, signer, memo, k_book)
        .await
        .map(|(res, _)| res)
}

/// [`checkpoint_carried_with_totals`] together with its native journal observation census.
pub async fn checkpoint_carried_with_totals_counted<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
    memo: &mut CarriedAccumulator,
    k_book: &[u8; 32],
) -> Result<(Result<Checkpointed, Refusal>, AccumulatorReadWork), KernelError> {
    checkpoint_inner(db, ctx, book, signer, Some(memo), Some(k_book)).await
}

/// [`checkpoint_carried`] together with its native journal observation census.
pub async fn checkpoint_carried_counted<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
    memo: &mut CarriedAccumulator,
) -> Result<(Result<Checkpointed, Refusal>, AccumulatorReadWork), KernelError> {
    checkpoint_inner(db, ctx, book, signer, Some(memo), None).await
}

/// [`checkpoint`] together with its native journal observation census so tests
/// and witnesses can verify that clean sequential checkpoints share a single
/// `Database::vertices_at` read instead of re-scanning the book for the
/// predecessor prefix.
pub async fn checkpoint_counted<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
) -> Result<(Result<Checkpointed, Refusal>, AccumulatorReadWork), KernelError> {
    checkpoint_inner(db, ctx, book, signer, None, None).await
}

#[allow(clippy::too_many_arguments)]
fn extend_carried_journal<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
    totals_key: Option<&[u8; 32]>,
    stored_prev: &StoredState,
    mut carried: CarriedState,
    through: CommitSeq,
    boundary: CommitSeq,
    access_boundary: CommitSeq,
    work: &mut AccumulatorReadWork,
) -> Result<Option<CarriedState>, KernelError> {
    let prev = &stored_prev.state;
    if carried.book_id != book.book_id
        || carried.state_oid != stored_prev.oid
        || carried.signer_public_key != signer.public_key()
        || carried.totals_key != totals_key.copied()
        || carried.through_seq != prev.through_seq
        || stored_prev.recorded_at != carried.publication.commit_seq
        || prev.through_seq >= through
        || carried.journal.evidence_after != Some(boundary)
        || carried.journal.access_after != Some(access_boundary)
    {
        return Ok(None);
    }
    if fa_journal::rows::marker_at_if_retained(db, stored_prev.recorded_at)?
        != Some(carried.publication)
    {
        return Ok(None);
    }
    // The Chronicle marker commits to the checked prefix and to our signed
    // checkpoint's own publication. Audit every subsequent delta for writes to
    // protected state, checkpoint, record and fragment vertices.
    let batches = match db.delta_since(stored_prev.recorded_at) {
        Ok(batches) => batches,
        Err(fgdb::ReadError::DeltaCursorRetired { .. }) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut cursor = stored_prev.recorded_at;
    let mut new_protected = BTreeSet::new();
    let mut new_records = Vec::new();
    for batch in batches {
        let seq = batch.commit_seq();
        if seq > through {
            break;
        }
        if cursor.0.checked_add(1) != Some(seq.0) {
            return Ok(None);
        }
        for coordinate in batch.coordinate_entries() {
            for delta in &coordinate.rows {
                ctx.query()
                    .checkpoint()
                    .map_err(WriteTxnError::Interrupted)?;
                work.delta_rows_examined = work.delta_rows_examined.saturating_add(1);
                match delta {
                    DeltaRow::CreateVertex {
                        vid,
                        birth_ordinal,
                        labels,
                        props,
                        valid_time,
                    } => {
                        if valid_time.is_some() || carried.protected.contains(vid) {
                            return Ok(None);
                        }
                        // Another publication after the memo's marker needs a
                        // fresh head check, even if the pointer was restored.
                        if labels.contains(&label::ACCUMULATOR_STATE)
                            || labels.contains(&label::TRANSPARENCY_CHECKPOINT)
                        {
                            return Ok(None);
                        }
                        if labels.contains(&label::ACCOUNT) || labels.contains(&label::UNIT) {
                            carried.totals = None;
                        }
                        if labels.contains(&label::ENTRY_FRAGMENT) && !new_protected.insert(*vid) {
                            return Ok(None);
                        }
                        if crate::journal::has_record_labels(labels) {
                            if !new_protected.insert(*vid) {
                                return Ok(None);
                            }
                            if labels.contains(&label::ACCESS_EVENT)
                                && labels.as_slice() != [label::ACCESS_EVENT]
                            {
                                return Ok(None);
                            }
                            let is_entry = labels.contains(&label::ENTRY);
                            let effective_boundary = if labels.contains(&label::ACCESS_EVENT) {
                                access_boundary
                            } else {
                                boundary
                            };
                            if !is_entry && seq <= effective_boundary {
                                continue;
                            }
                            work.journal_records_decoded =
                                work.journal_records_decoded.saturating_add(1);
                            // CreateVertex carries the committed labels and values at birth.
                            // The remaining suffix must leave this identity untouched.
                            let created_row = VertexRow {
                                vid: *vid,
                                birth_ordinal: *birth_ordinal,
                                created_at: seq,
                                retired_at: None,
                                labels: labels.clone(),
                                props: props.clone(),
                            };
                            if let Some(record) = Record::of_row_at(db, &created_row, through)? {
                                let stored_payload = if is_entry {
                                    fa_journal::entry_storage::payload_at(db, &created_row, through)
                                } else {
                                    bytes(
                                        &created_row,
                                        property::FA_PAYLOAD,
                                        "carried record payload",
                                    )
                                };
                                if stored_payload.ok().as_deref()
                                    != Some(record.payload()?.as_slice())
                                    || bytes(
                                        &created_row,
                                        property::FA_DIGEST,
                                        "carried record digest",
                                    )
                                    .ok()
                                    .as_deref()
                                        != Some(record.record_digest()?.as_slice())
                                {
                                    return Ok(None);
                                }
                                new_records.push((*vid, record, seq));
                            }
                        }
                    }
                    DeltaRow::Property {
                        elem: ElementId::Vertex(vid),
                        property: key,
                        ..
                    } => {
                        if carried.protected.contains(vid) || new_protected.contains(vid) {
                            return Ok(None);
                        }
                        // The totals were counted with the accounts and the unit
                        // table as they were. A complete reading checks both.
                        if (*vid == book_root() && *key == property::UNIT_TABLE_DIGEST)
                            || carried
                                .totals
                                .as_ref()
                                .is_some_and(|fold| fold.rests_on(*vid))
                        {
                            carried.totals = None;
                        }
                    }
                    DeltaRow::CreateEdge { .. }
                    | DeltaRow::DeleteEdge { .. }
                    | DeltaRow::Property {
                        elem: ElementId::Edge(_),
                        ..
                    } => {}
                    _ => return Ok(None),
                }
            }
        }
        cursor = seq;
    }
    if cursor != through {
        return Ok(None);
    }
    let journal = &mut carried.journal;
    if journal.extend_with_records(through, new_records).is_err() {
        return Ok(None);
    }
    if journal.root_at(prev.leaf_count) != Some(prev.root)
        || journal.peaks_at(prev.leaf_count).as_ref() != Some(&prev.peaks)
    {
        return Ok(None);
    }
    carried.protected.extend(new_protected);
    Ok(Some(carried))
}

async fn checkpoint_inner<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
    mut memo: Option<&mut CarriedAccumulator>,
    totals_key: Option<&[u8; 32]>,
) -> Result<(Result<Checkpointed, Refusal>, AccumulatorReadWork), KernelError> {
    let mut work = AccumulatorReadWork::default();
    let through = db.frontier()?;
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    let basis = txn.basis();
    if basis != through {
        txn.abort();
        return Ok((
            Err(Refusal::new(
                code::BASIS_MOVED,
                exit::CONFLICT,
                format!(
                    "the book moved from {} to {} while the accumulator was computed",
                    through.0, basis.0
                ),
                "plan §5.10 (an aggregate basis must equal the head at publication)",
                "checkpoint again",
            )),
            work,
        ));
    }
    let Some(root_row) = fa_journal::op_witness::txn_vertex(&txn, db, book_root())? else {
        txn.abort();
        return Err(KernelError::Corrupt(
            "the book root vertex is missing".into(),
        ));
    };
    // The predecessor as the head names it. A head or predecessor that is
    // malformed, absent, or not the object its oid names is tampering:
    // refused with exit 8, like a predecessor the journal does not extend.
    let prev = match head_of(&root_row) {
        Ok(None) => Ok(None),
        Ok(Some(oid)) => match fa_journal::op_witness::txn_vertex(&txn, db, state_vid(&oid))? {
            None => Err(KernelError::Corrupt(
                "accumulator_head names an absent state".into(),
            )),
            Some(row) => stored(&row, &oid).map(Some),
        },
        Err(e) => Err(e),
    };
    let prev = match prev {
        Ok(prev) => prev,
        Err(KernelError::Corrupt(why)) => {
            txn.abort();
            return Ok((Err(drift(why)), work));
        }
        Err(e) => {
            txn.abort();
            return Err(e);
        }
    };
    let boundary = chained_boundary(prev.as_ref().map(|p| &p.state));
    let access_boundary = chained_access_boundary(prev.as_ref().map(|p| &p.state));
    // Consume the disposable memo. On any failure the next call rebuilds; a
    // partially extended journal is never installed or exposed to readers.
    let previous_memo = memo.as_deref_mut().and_then(|m| m.state.take());
    let carried_hit = if let (Some(stored_prev), Some(carried)) = (prev.as_ref(), previous_memo) {
        match extend_carried_journal(
            db,
            ctx,
            book,
            signer,
            totals_key,
            stored_prev,
            carried,
            through,
            boundary,
            access_boundary,
            &mut work,
        ) {
            Ok(hit) => hit,
            Err(error @ KernelError::Txn(WriteTxnError::Interrupted(_))) => {
                txn.abort();
                return Err(error);
            }
            Err(_) => None,
        }
    } else {
        None
    };

    let (journal, protected, previous_summary, carried_totals) = if let Some(carried) = carried_hit
    {
        work.shared_prefixes = work.shared_prefixes.saturating_add(1);
        (
            carried.journal,
            carried.protected,
            Some(carried.summary),
            carried.totals,
        )
    } else {
        let mut jwork = JournalReadWork {
            full_reads: 1,
            ..JournalReadWork::default()
        };
        let rows = match fa_journal::op_witness::vertices_at(db, through) {
            Ok(rows) => rows,
            Err(error) => {
                work.accumulate(jwork);
                txn.abort();
                return Err(error.into());
            }
        };
        // The root pointer is a projection. A well-formed pointer to an
        // earlier publication (or a cleared pointer) cannot authorize a fork
        // past a state or checkpoint already present in this snapshot.
        // An in-place mutation of the head's own checkpoint vertex is NOT an
        // omitted later publication: leave it for the predecessor checkpoint
        // verification below so it reports FA-REF-127 (CHECKPOINT_INVALID).
        if let Some(later) = rows.iter().find(|row| {
            let is_head_checkpoint = prev
                .as_ref()
                .is_some_and(|head| row.vid == checkpoint_vid(&head.oid));
            (row.labels.contains(&label::ACCUMULATOR_STATE)
                || (row.labels.contains(&label::TRANSPARENCY_CHECKPOINT) && !is_head_checkpoint))
                && prev
                    .as_ref()
                    .is_none_or(|head| row.created_at > head.recorded_at)
        }) {
            jwork.vertices_read = rows.len();
            work.accumulate(jwork);
            txn.abort();
            return Ok((
                Err(drift(format!(
                    "accumulator_head omits the notary publication at sequence {}",
                    later.created_at.0
                ))),
                work,
            ));
        }
        let protected: BTreeSet<_> = rows
            .iter()
            .filter(|row| {
                protected_record_row(row)
                    || row.labels.contains(&label::ACCUMULATOR_STATE)
                    || row.labels.contains(&label::TRANSPARENCY_CHECKPOINT)
            })
            .map(|row| row.vid)
            .collect();
        let read = Journal::from_native_rows(
            db,
            book,
            through,
            Some(boundary),
            Some(access_boundary),
            rows,
            &mut jwork,
        );
        work.accumulate(jwork);
        let journal = match read {
            Ok(journal) => journal,
            Err(KernelError::Corrupt(why)) => {
                txn.abort();
                return Ok((Err(drift(why)), work));
            }
            Err(KernelError::Model(error)) => {
                txn.abort();
                return Ok((
                    Err(drift(format!(
                        "the journal contains an invalid record payload: {error}"
                    ))),
                    work,
                ));
            }
            Err(error) => {
                txn.abort();
                return Err(error);
            }
        };
        match journal.verify_unchanged_at_counted(db, through, &mut work.immutability_point_reads) {
            Ok(Ok(())) => {}
            Ok(Err(refusal)) => {
                txn.abort();
                return Ok((Err(refusal), work));
            }
            Err(error) => {
                txn.abort();
                return Err(error);
            }
        }
        if let Some(stored_prev) = prev.as_ref() {
            let prev = &stored_prev.state;
            // Publish only over a predecessor verification accepts: recorded
            // after the prefix it covers, and exactly what the journal through
            // its own sequence reproduces (so its leaf count is the count
            // through that sequence, not a prefix with an advanced sequence).
            if stored_prev.recorded_at <= prev.through_seq {
                txn.abort();
                return Ok((
                    Err(drift(format!(
                        "the last accumulator state was recorded at {} but claims a prefix through {}",
                        stored_prev.recorded_at.0, prev.through_seq.0
                    ))),
                    work,
                ));
            }
            let shared_ok = match shared_predecessor_check(
                db,
                ctx,
                book,
                signer,
                totals_key,
                stored_prev,
                &journal,
                &protected,
                through,
                &mut work,
            ) {
                Ok(ok) => ok,
                Err(error @ KernelError::Txn(WriteTxnError::Interrupted(_))) => {
                    txn.abort();
                    return Err(error);
                }
                Err(_) => false,
            };
            if shared_ok {
                work.shared_prefixes = work.shared_prefixes.saturating_add(1);
            } else {
                work.literal_prefixes = work.literal_prefixes.saturating_add(1);
                let prev_journal = match supported_counted(db, book, prev, &mut work)? {
                    Ok(j) => j,
                    Err(refusal) => {
                        txn.abort();
                        return Ok((
                            Err(drift(format!(
                                "the last accumulator state is not what the journal reproduces: {}",
                                refusal.message
                            ))),
                            work,
                        ));
                    }
                };
                let finding = match load_unchanged_checkpoint(db, stored_prev, through)? {
                    Err(finding) => Some(finding),
                    Ok(stored_cp) => {
                        let prev_totals_root = if stored_cp
                            .checkpoint
                            .body
                            .totals_index_root
                            .is_some()
                        {
                            match totals_key {
                                None => {
                                    txn.abort();
                                    return Ok((
                                            Err(checkpoint_invalid(
                                                "the last checkpoint commits a totals_index_root, which requires the book's totals key to recompute"
                                                    .to_string(),
                                            )),
                                            work,
                                        ));
                                }
                                Some(k_book) => match compute_totals_root_for_leaves(
                                    db,
                                    book,
                                    prev_journal.book_id,
                                    prev_journal.branch_id,
                                    prev_journal.through_seq,
                                    &prev_journal.root(),
                                    &prev_journal.leaves,
                                    k_book,
                                )? {
                                    Ok(root) => Some(root),
                                    Err(refusal) => {
                                        txn.abort();
                                        return Ok((Err(refusal), work));
                                    }
                                },
                            }
                        } else {
                            None
                        };
                        let expected = expected_checkpoint(
                            db,
                            ctx,
                            book,
                            &prev_journal,
                            &stored_prev.oid,
                            stored_cp.checkpoint.body.time_evidence_oid.is_some(),
                            prev_totals_root,
                            signer,
                        )?;
                        (stored_cp.checkpoint != expected).then(|| {
                            "the last checkpoint is not what the journal and the book's key reproduce"
                                .to_string()
                        })
                    }
                };
                if let Some(finding) = finding {
                    txn.abort();
                    return Ok((Err(checkpoint_invalid(finding)), work));
                }
                let extends = prev.book_id == journal.book_id
                    && prev.branch_id == journal.branch_id
                    && prev.through_seq < through
                    && journal.root_at(prev.leaf_count) == Some(prev.root)
                    && journal.peaks_at(prev.leaf_count).as_ref() == Some(&prev.peaks);
                if !extends {
                    txn.abort();
                    return Ok((
                        Err(drift(format!(
                            "the journal through {} does not extend the last accumulator state ({} leaves through {}): history was rewritten or the state is corrupt",
                            through.0, prev.leaf_count, prev.through_seq.0
                        ))),
                        work,
                    ));
                }
            }
        }
        (journal, protected, None, None)
    };
    let prev_oid = prev.map(|p| p.oid);

    let state = AccumulatorState::of_journal(&journal, prev_oid);
    let payload = state
        .canonical_bytes()
        .map_err(fa_model::EntryError::Encode)?;
    let oid = state_oid(&payload);
    let svid = state_vid(&oid);
    let mut props = vec![
        (
            property::FA_PAYLOAD,
            CanonicalScalar::bytes(payload.clone())
                .map_err(|_| KernelError::Scalar("accumulator_state.payload"))?,
        ),
        (property::FA_DIGEST, oid_scalar(&oid)?),
        (
            property::BOOK_ID,
            CanonicalScalar::bytes(book.book_id.0.to_vec())
                .map_err(|_| KernelError::Scalar("book_id"))?,
        ),
    ];
    props.sort_by_key(|(k, _)| k.0);
    let mut batch = WriteBatch::new(relation::DERIVED_FROM);
    batch.create_vertex(svid, vec![label::ACCUMULATOR_STATE], props);
    batch.compare_and_set_vertex_property(
        book_root(),
        property::ACCUMULATOR_HEAD,
        prev_oid.as_ref().map(oid_scalar).transpose()?,
        oid_scalar(&oid)?,
        WriteMismatchPolicy::AbortWrite,
    );
    if let Some(prev) = &prev_oid {
        let pvid = state_vid(prev);
        batch.add_edge(
            edge_id(relation::DERIVED_FROM, svid, pvid),
            svid,
            pvid,
            vec![],
        );
    }

    // The signed checkpoint beside the state, in the same transaction.
    // Amounts the totals index cannot hold cost the book its single-balance
    // proofs, never its checkpoints: the journal itself is still committed.
    let mut totals = None;
    let (new_totals_root, totals_omitted) = match totals_key {
        Some(k_book) => {
            let root = match totals_fold(
                db,
                book,
                journal.through_seq,
                &journal.leaves,
                carried_totals,
            )? {
                Ok(fold) => totals_root(
                    totals.insert(fold),
                    journal.book_id,
                    journal.branch_id,
                    journal.through_seq,
                    &journal.root(),
                    k_book,
                )?,
                Err(refusal) => Err(refusal),
            };
            match root {
                Ok(root) => (Some(root), None),
                Err(refusal) if refusal.code == code::TOTALS_OVERFLOW => {
                    (None, Some(refusal.message))
                }
                Err(refusal) => {
                    txn.abort();
                    return Ok((Err(refusal), work));
                }
            }
        }
        None => (None, None),
    };
    let summary = PrefixSummary::derive(&journal, previous_summary, true, &mut work)?;
    let cp = summary.checkpoint(db, ctx, book, &journal, &oid, new_totals_root, signer)?;
    let cp_bytes = cp.canonical_bytes().map_err(fa_model::EntryError::Encode)?;
    let cp_oid = checkpoint_oid(&cp_bytes);
    let cvid = checkpoint_vid(&oid);
    let mut cprops = vec![
        (
            property::FA_PAYLOAD,
            CanonicalScalar::bytes(cp_bytes.clone())
                .map_err(|_| KernelError::Scalar("checkpoint.payload"))?,
        ),
        (property::FA_DIGEST, oid_scalar(&cp_oid)?),
        (
            property::BOOK_ID,
            CanonicalScalar::bytes(book.book_id.0.to_vec())
                .map_err(|_| KernelError::Scalar("book_id"))?,
        ),
    ];
    cprops.sort_by_key(|(k, _)| k.0);
    let mut checkpoints = WriteBatch::new(relation::CHECKPOINTS);
    checkpoints.create_vertex(cvid, vec![label::TRANSPARENCY_CHECKPOINT], cprops);
    checkpoints.add_edge(
        edge_id(relation::CHECKPOINTS, cvid, svid),
        cvid,
        svid,
        vec![],
    );
    txn.write_ordered(db, vec![batch, checkpoints])?;
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => {
            if let Some(memo) = memo {
                // This commit already succeeded. Without a retained marker for
                // its immediate successor to the verified prefix, leave the next
                // checkpoint on the literal path.
                memo.state = if through.0.checked_add(1) == Some(seq.0) {
                    fa_journal::rows::marker_at(db, seq)
                        .ok()
                        .flatten()
                        .map(|publication| {
                            let mut protected = protected;
                            protected.extend([svid, cvid]);
                            CarriedState {
                                book_id: book.book_id,
                                through_seq: through,
                                publication,
                                state_oid: oid,
                                signer_public_key: signer.public_key(),
                                totals_key: totals_key.copied(),
                                journal,
                                protected,
                                summary,
                                totals,
                            }
                        })
                } else {
                    None
                };
            }
            Ok((
                Ok(Checkpointed {
                    stored: StoredState {
                        oid,
                        vid: svid,
                        recorded_at: seq,
                        state,
                        bytes: payload,
                    },
                    checkpoint: StoredCheckpoint {
                        oid: cp_oid,
                        vid: cvid,
                        checkpoint: cp,
                        bytes: cp_bytes,
                    },
                    leaf_kinds: summary.kinds,
                    totals_omitted,
                }),
                work,
            ))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::FirstCommitterWins { .. }
            | fgdb::WriteError::CompareAndSetMismatch(_)
            | fgdb::WriteError::AlreadyLive { .. },
        )) => Ok((
            Err(Refusal::new(
                code::HEAD_MOVED,
                exit::CONFLICT,
                "another accumulator state was published from the same head",
                "plan §13.2 (prev_state_oid moves under a compare-and-set)",
                "checkpoint again; the new state will extend the winner",
            )),
            work,
        )),
        Err(e) => Err(e.into()),
    }
}

#[allow(clippy::too_many_arguments)]
fn shared_predecessor_check<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
    totals_key: Option<&[u8; 32]>,
    stored_prev: &StoredState,
    journal: &Journal,
    protected: &BTreeSet<VId>,
    through: CommitSeq,
    work: &mut AccumulatorReadWork,
) -> Result<bool, KernelError> {
    let prev = &stored_prev.state;
    if prev.book_id != journal.book_id
        || prev.branch_id != journal.branch_id
        || prev.through_seq >= through
    {
        return Ok(false);
    }
    if admit_boundary_chain(db, book, prev, through)?.is_err() {
        return Ok(false);
    }
    if !unchanged_record_history(db, ctx, prev.through_seq, through, protected, work)? {
        return Ok(false);
    }
    let count = journal
        .leaves
        .partition_point(|leaf| leaf.envelope.commit_seq <= prev.through_seq);
    let Some(root) = journal.root_at(count as u64) else {
        return Ok(false);
    };
    let Some(peaks) = journal.peaks_at(count as u64) else {
        return Ok(false);
    };
    let expected = AccumulatorState {
        book_id: journal.book_id,
        branch_id: journal.branch_id,
        through_seq: prev.through_seq,
        leaf_count: count as u64,
        root,
        peaks,
        prev_state_oid: prev.prev_state_oid,
        evidence_after: prev.evidence_after,
        access_after: prev.access_after,
    };
    if expected != *prev {
        return Ok(false);
    }
    let Ok(stored_cp) = load_unchanged_checkpoint(db, stored_prev, through)? else {
        return Ok(false);
    };
    let mut latest_time = None;
    let mut latest_witness_policy = None;
    let check_time = stored_cp.checkpoint.body.time_evidence_oid.is_some();
    for leaf in &journal.leaves[..count] {
        ctx.query()
            .checkpoint()
            .map_err(WriteTxnError::Interrupted)?;
        if check_time && leaf.envelope.is_entry() {
            let (time_oid, policy_oid) = inspect_entry_leaf(journal, leaf)?;
            if let Some(oid) = time_oid {
                latest_time = Some(oid);
            }
            if let Some(oid) = policy_oid {
                latest_witness_policy = Some(oid);
            }
        } else if leaf.envelope.is_entry()
            && leaf.envelope.class == EntryClass::POLICY_CONTROL
            && let Some(oid) = leaf_witness_policy(journal, leaf)?
        {
            latest_witness_policy = Some(oid);
        }
    }
    let expected_totals_root = if stored_cp.checkpoint.body.totals_index_root.is_some() {
        let Some(k_book) = totals_key else {
            return Ok(false);
        };
        match compute_totals_root_for_leaves(
            db,
            book,
            journal.book_id,
            journal.branch_id,
            prev.through_seq,
            &expected.root,
            &journal.leaves[..count],
            k_book,
        )? {
            Ok(root) => Some(root),
            Err(_) => return Ok(false),
        }
    } else {
        None
    };
    let body = CheckpointBody {
        statement: expected.statement(),
        state_oid: stored_prev.oid,
        scope_index_root: checkpoint_scope_root(
            journal.book_id,
            journal.branch_id,
            &journal.leaves[..count],
        ),
        substrate_chain_commitment: chain_commitment(db, ctx, book, prev.through_seq)?,
        witness_policy_oid: latest_witness_policy,
        time_evidence_oid: stored_cp.checkpoint.body.time_evidence_oid.and(latest_time),
        totals_index_root: expected_totals_root,
    };
    Ok(sign_checkpoint(body, signer)? == stored_cp.checkpoint)
}

/// One state's recomputation from the journal prefix it claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateCheck {
    pub oid: Oid,
    pub through_seq: CommitSeq,
    pub leaf_count: u64,
    pub recorded_at: CommitSeq,
    /// The state's evidence boundary (`None`: entries alone).
    pub evidence_after: Option<CommitSeq>,
    /// The state's AccessEvent boundary (`None`: access events not covered).
    pub access_after: Option<CommitSeq>,
    /// The recomputed prefix's leaves by kind; `None` when the prefix was
    /// not read (the state was refused before recomputation).
    pub leaf_kinds: Option<LeafKinds>,
    /// `None` when green; otherwise what failed.
    pub finding: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccumulatorVerification {
    /// Newest first, as far as the chain could be followed.
    pub states: Vec<StateCheck>,
    /// Why the chain could not be followed further: a malformed head
    /// pointer, or a named state that is absent, mislabeled, undecodable, or
    /// not the object its oid names, or a cycle. Tampering is a finding,
    /// never a read error.
    pub broken: Option<String>,
    /// State or checkpoint vertices the chain does not reach (a forged or
    /// orphaned object).
    pub unchained: Vec<VId>,
}

/// Logical native-read work in [`verify_accumulator_counted`], including
/// unsuccessful shared observations before a literal fallback. This is not a
/// total-operation complexity bound: scope-index hashing, certified chain
/// commitments, TimeEvidence authentication, fragment reads, state/checkpoint
/// point reads and the final orphan inventory are separate work.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccumulatorReadWork {
    pub journal_full_reads: usize,
    pub journal_rows_read: usize,
    pub journal_records_decoded: usize,
    pub immutability_point_reads: usize,
    pub delta_rows_examined: usize,
    /// Entry payloads authenticated for TimeEvidence in the new signed body.
    pub publication_time_entries: usize,
    /// Full scope-index constructions for the new signed body.
    pub publication_scope_rebuilds: usize,
    /// States successfully recomputed over borrowed slices of one journal.
    pub shared_prefixes: usize,
    /// States processed by the original per-prefix verifier.
    pub literal_prefixes: usize,
}

impl AccumulatorReadWork {
    fn accumulate(&mut self, work: JournalReadWork) {
        self.journal_full_reads = self.journal_full_reads.saturating_add(work.full_reads);
        self.journal_rows_read = self.journal_rows_read.saturating_add(work.vertices_read);
        self.journal_records_decoded = self
            .journal_records_decoded
            .saturating_add(work.records_decoded);
    }
}

impl AccumulatorVerification {
    #[must_use]
    pub fn is_green(&self) -> bool {
        self.broken.is_none()
            && self.unchained.is_empty()
            && self.states.iter().all(|s| s.finding.is_none())
    }
}

/// The coverage boundaries a state may carry after `prev` (`None` for the
/// oldest state on the chain). Each legacy boundary can be activated only
/// once, at its derived sequence, and can never move or disappear.
fn boundary_admitted(state: &AccumulatorState, prev: Option<&AccumulatorState>) -> bool {
    let evidence = match state.evidence_after {
        None => prev.is_none_or(|p| p.evidence_after.is_none()),
        Some(b) => b == chained_boundary(prev),
    };
    let access = match state.access_after {
        None => prev.is_none_or(|p| p.access_after.is_none()),
        Some(b) => {
            b == chained_access_boundary(prev)
                && state.evidence_after.is_some_and(|evidence| evidence <= b)
        }
    };
    evidence && access
}

fn boundary_finding(state: &AccumulatorState, prev: Option<&AccumulatorState>) -> String {
    format!(
        "its evidence boundary {} or access boundary {} is not the one its place on the chain implies ({} / {})",
        state
            .evidence_after
            .map_or_else(|| "none".to_string(), |b| b.0.to_string()),
        state
            .access_after
            .map_or_else(|| "none".to_string(), |b| b.0.to_string()),
        chained_boundary(prev).0,
        chained_access_boundary(prev).0
    )
}

/// A selected state cannot choose its own coverage, or inherit coverage
/// from an ancestor that illegally moved or removed a boundary. Follow
/// its retained ancestry at one observed frontier; this checks identities,
/// coverage, and recorded prefix order without replaying every old prefix.
fn admit_boundary_chain<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    state: &AccumulatorState,
    observed_at: CommitSeq,
) -> Outcome<()> {
    let mut state = state.clone();
    let mut seen = BTreeSet::new();
    loop {
        if state.book_id != book.book_id || state.branch_id != Id128::TRUNK {
            return Ok(Err(drift(
                "the selected state's coverage chain names another book or branch".into(),
            )));
        }
        let previous = match state.prev_state_oid {
            None => None,
            Some(oid) => {
                if !seen.insert(oid) {
                    return Ok(Err(drift(
                        "the selected state's coverage chain has a cycle".into(),
                    )));
                }
                match load(db, &oid, observed_at) {
                    Ok(previous) => Some(previous),
                    Err(KernelError::Corrupt(why)) => {
                        return Ok(Err(drift(format!(
                            "the selected state's coverage chain is broken: {why}"
                        ))));
                    }
                    Err(error) => return Err(error),
                }
            }
        };
        if !boundary_admitted(&state, previous.as_ref().map(|p| &p.state)) {
            return Ok(Err(drift(boundary_finding(
                &state,
                previous.as_ref().map(|p| &p.state),
            ))));
        }
        match previous {
            None => return Ok(Ok(())),
            Some(previous) => {
                if previous.recorded_at <= previous.state.through_seq {
                    return Ok(Err(drift(format!(
                        "the selected state's coverage ancestor was recorded at {} but claims a prefix through {}",
                        previous.recorded_at.0, previous.state.through_seq.0
                    ))));
                }
                if previous.state.through_seq >= state.through_seq
                    || previous.recorded_at > state.through_seq
                    || previous.state.leaf_count > state.leaf_count
                {
                    return Ok(Err(drift(format!(
                        "the selected state's coverage chain does not extend its predecessor (through {}, {} leaves, recorded at {}) with its prefix through {} and {} leaves",
                        previous.state.through_seq.0,
                        previous.state.leaf_count,
                        previous.recorded_at.0,
                        state.through_seq.0,
                        state.leaf_count
                    ))));
                }
                state = previous.state;
            }
        }
    }
}

/// FA-INV-14 by recomputation: every state on the chain is rebuilt from the
/// journal prefix it names and must match field for field; its checkpoint
/// is rebuilt from the same prefix and signed again by `signer` (Ed25519 is
/// deterministic) and must match byte for byte; each state extends its
/// predecessor; each was recorded after the prefix it covers; each carries
/// the coverage boundaries its place on the chain implies; and every state
/// and checkpoint vertex in the store is on the chain. Every checkpointed
/// record must also retain its label, creating sequence, payload and digest
/// at the observed head: historical MVCC versions alone cannot show a later
/// rewrite or retirement. On a clean append-only chain one complete native
/// journal observation supplies every prefix, after a gap-free delta audit
/// proves that none of its record roots or storage fragments changed between
/// those prefixes and the observed head. Every leaf is still checked at that
/// head. A mutation, unavailable delta window, invalid chain, or unsuccessful
/// recomputation uses the original per-prefix verifier and its diagnostics.
pub fn verify_accumulator<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
) -> Result<AccumulatorVerification, KernelError> {
    verify_accumulator_with_totals_counted(db, ctx, book, signer, None)
        .map(|(verification, _)| verification)
}

/// [`verify_accumulator`] with optional book totals key `K_book` (`fa-r8zg.55`),
/// recomputing `totals_index_root` for every minor-1 checkpoint on the chain
/// while still verifying legacy minor-0 checkpoints byte-for-byte.
pub fn verify_accumulator_with_totals<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
    totals_key: Option<&[u8; 32]>,
) -> Result<AccumulatorVerification, KernelError> {
    verify_accumulator_with_totals_counted(db, ctx, book, signer, totals_key)
        .map(|(verification, _)| verification)
}

/// The same verification and findings, with counters for the native journal
/// observation. No persisted cache, prior verdict or caller-supplied summary
/// is an authority for this computation.
pub fn verify_accumulator_counted<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
) -> Result<(AccumulatorVerification, AccumulatorReadWork), KernelError> {
    verify_accumulator_with_totals_counted(db, ctx, book, signer, None)
}

/// [`verify_accumulator_counted`] with optional book totals key `K_book`.
pub fn verify_accumulator_with_totals_counted<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
    totals_key: Option<&[u8; 32]>,
) -> Result<(AccumulatorVerification, AccumulatorReadWork), KernelError> {
    let at = db.frontier()?;
    let (chain, broken) = walk(db, at)?;
    let mut work = AccumulatorReadWork::default();
    let shared = if broken.is_none() {
        match shared_state_checks(db, ctx, book, signer, totals_key, &chain, at, &mut work) {
            Ok(shared) => shared,
            Err(error @ KernelError::Txn(WriteTxnError::Interrupted(_))) => return Err(error),
            // The shortcut never decides a content error, refusal or I/O
            // diagnostic. The literal sequence decides the first error.
            Err(_) => None,
        }
    } else {
        None
    };
    let states = match shared {
        Some(states) => {
            work.shared_prefixes = states.len();
            states
        }
        None => literal_state_checks(db, ctx, book, signer, totals_key, &chain, at, &mut work)?,
    };
    let on_chain: BTreeSet<VId> = chain
        .iter()
        .flat_map(|s| [s.vid, checkpoint_vid(&s.oid)])
        .collect();
    let unchained = fa_journal::op_witness::vertices_at(db, at)?
        .into_iter()
        .filter(|row| {
            (row.labels.contains(&label::ACCUMULATOR_STATE)
                || row.labels.contains(&label::TRANSPARENCY_CHECKPOINT))
                && !on_chain.contains(&row.vid)
        })
        .map(|row| row.vid)
        .collect();
    Ok((
        AccumulatorVerification {
            states,
            broken,
            unchained,
        },
        work,
    ))
}

/// Prove that the latest retained population is also the complete population
/// of every earlier selected prefix. No deletion or label change is modeled:
/// either could hide a historical record not present in the latest snapshot.
/// Changes to any protected root or Entry fragment, including an unrelated
/// property or a write followed by restoration, likewise force literal reads.
fn unchanged_record_history<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    from: CommitSeq,
    at: CommitSeq,
    protected: &BTreeSet<VId>,
    work: &mut AccumulatorReadWork,
) -> Result<bool, KernelError> {
    let Ok(batches) = db.delta_since(from) else {
        return Ok(false);
    };
    let mut through = from;
    for batch in batches {
        let seq = batch.commit_seq();
        if seq > at {
            break;
        }
        if through.0.checked_add(1) != Some(seq.0) {
            return Ok(false);
        }
        for coordinate in batch.coordinate_entries() {
            for row in &coordinate.rows {
                ctx.query()
                    .checkpoint()
                    .map_err(WriteTxnError::Interrupted)?;
                work.delta_rows_examined = work.delta_rows_examined.saturating_add(1);
                let unchanged = match row {
                    DeltaRow::CreateVertex { valid_time, .. } => valid_time.is_none(),
                    DeltaRow::Property {
                        elem: ElementId::Vertex(vid),
                        ..
                    } => !protected.contains(vid),
                    // Edges do not define the authoritative record population
                    // or the authenticated Entry fragment bodies.
                    DeltaRow::CreateEdge { .. }
                    | DeltaRow::DeleteEdge { .. }
                    | DeltaRow::Property {
                        elem: ElementId::Edge(_),
                        ..
                    } => true,
                    _ => false,
                };
                if !unchanged {
                    return Ok(false);
                }
            }
        }
        through = seq;
    }
    Ok(through == at)
}

/// A successful shared observation is used only for a completely reproduced
/// chain. Any unsuccessful attempt is discarded, so error/refusal precedence
/// and each StateCheck still come from the original verifier below.
#[allow(clippy::too_many_arguments)]
fn shared_state_checks<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
    totals_key: Option<&[u8; 32]>,
    chain: &[StoredState],
    at: CommitSeq,
    work: &mut AccumulatorReadWork,
) -> Result<Option<Vec<StateCheck>>, KernelError> {
    let (Some(newest), Some(oldest)) = (chain.first(), chain.last()) else {
        return Ok(None);
    };
    if chain.len() < 2 || newest.state.through_seq > at {
        return Ok(None);
    }
    for (index, stored) in chain.iter().enumerate() {
        let state = &stored.state;
        let previous = chain.get(index + 1);
        if state.book_id != book.book_id
            || state.branch_id != Id128::TRUNK
            || stored.recorded_at <= state.through_seq
            || !boundary_admitted(state, previous.map(|p| &p.state))
            || previous.is_some_and(|p| {
                p.state.through_seq >= state.through_seq
                    || p.state.leaf_count > state.leaf_count
                    || p.recorded_at > state.through_seq
            })
        {
            return Ok(None);
        }
    }

    let mut counted = JournalReadWork {
        full_reads: 1,
        ..JournalReadWork::default()
    };
    let rows = match fa_journal::op_witness::vertices_at(db, newest.state.through_seq) {
        Ok(rows) => rows,
        Err(error) => {
            work.accumulate(counted);
            return Err(error.into());
        }
    };
    let protected: BTreeSet<_> = rows
        .iter()
        .filter(|row| protected_record_row(row))
        .map(|row| row.vid)
        .collect();
    let read = Journal::from_native_rows(
        db,
        book,
        newest.state.through_seq,
        newest.state.evidence_after,
        newest.state.access_after,
        rows,
        &mut counted,
    );
    work.accumulate(counted);
    let journal = read?;
    if !unchanged_record_history(db, ctx, oldest.state.through_seq, at, &protected, work)?
        || journal
            .verify_unchanged_at_counted(db, at, &mut work.immutability_point_reads)?
            .is_err()
    {
        return Ok(None);
    }

    let mut checks = Vec::with_capacity(chain.len());
    let mut cursor = 0;
    let mut kinds = LeafKinds::default();
    let mut latest_time = None;
    let mut latest_witness_policy = None;
    let mut totals: Option<TotalsFold> = None;
    // Coverage upgrades activate evidence only after their predecessor's
    // prefix, so a valid chain's old populations are exact borrowed prefixes
    // of this newest journal. The MMR already stores their roots and peaks.
    for stored in chain.iter().rev() {
        ctx.query()
            .checkpoint()
            .map_err(WriteTxnError::Interrupted)?;
        let state = &stored.state;
        let count = journal
            .leaves
            .partition_point(|leaf| leaf.envelope.commit_seq <= state.through_seq);
        let Some(root) = journal.root_at(count as u64) else {
            return Ok(None);
        };
        let Some(peaks) = journal.peaks_at(count as u64) else {
            return Ok(None);
        };
        let expected = AccumulatorState {
            book_id: journal.book_id,
            branch_id: journal.branch_id,
            through_seq: state.through_seq,
            leaf_count: count as u64,
            root,
            peaks,
            prev_state_oid: state.prev_state_oid,
            evidence_after: state.evidence_after,
            access_after: state.access_after,
        };
        if expected != *state {
            return Ok(None);
        }
        for leaf in &journal.leaves[cursor..count] {
            ctx.query()
                .checkpoint()
                .map_err(WriteTxnError::Interrupted)?;
            kinds.observe(&leaf.envelope);
            if leaf.envelope.is_entry() {
                let (time_oid, policy_oid) = inspect_entry_leaf(&journal, leaf)?;
                if let Some(oid) = time_oid {
                    latest_time = Some(oid);
                }
                if let Some(oid) = policy_oid {
                    latest_witness_policy = Some(oid);
                }
            }
        }
        cursor = count;
        let stored_cp = match load_unchanged_checkpoint(db, stored, at)? {
            Ok(checkpoint) => checkpoint,
            Err(_) => return Ok(None),
        };
        let expected_totals_root = if stored_cp.checkpoint.body.totals_index_root.is_some() {
            let Some(k_book) = totals_key else {
                return Ok(None);
            };
            // Older prefixes are counted one after the other. The newest is
            // read from the book again, so that a mistake in counting on would
            // show here.
            let carried = totals.take().filter(|_| stored.oid != newest.oid);
            let Ok(fold) = totals_fold(
                db,
                book,
                state.through_seq,
                &journal.leaves[..count],
                carried,
            )?
            else {
                return Ok(None);
            };
            let Ok(root) = totals_root(
                totals.insert(fold),
                journal.book_id,
                journal.branch_id,
                state.through_seq,
                &expected.root,
                k_book,
            )?
            else {
                return Ok(None);
            };
            Some(root)
        } else {
            None
        };
        let body = CheckpointBody {
            statement: expected.statement(),
            state_oid: stored.oid,
            scope_index_root: checkpoint_scope_root(
                journal.book_id,
                journal.branch_id,
                &journal.leaves[..count],
            ),
            substrate_chain_commitment: chain_commitment(db, ctx, book, state.through_seq)?,
            witness_policy_oid: latest_witness_policy,
            time_evidence_oid: stored_cp.checkpoint.body.time_evidence_oid.and(latest_time),
            totals_index_root: expected_totals_root,
        };
        if sign_checkpoint(body, signer)? != stored_cp.checkpoint {
            return Ok(None);
        }
        checks.push(StateCheck {
            oid: stored.oid,
            through_seq: state.through_seq,
            leaf_count: state.leaf_count,
            recorded_at: stored.recorded_at,
            evidence_after: state.evidence_after,
            access_after: state.access_after,
            leaf_kinds: Some(kinds),
            finding: None,
        });
    }
    checks.reverse();
    Ok(Some(checks))
}

#[allow(clippy::too_many_arguments)]
fn literal_state_checks<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    signer: &dyn CheckpointSigner,
    totals_key: Option<&[u8; 32]>,
    chain: &[StoredState],
    at: CommitSeq,
    work: &mut AccumulatorReadWork,
) -> Result<Vec<StateCheck>, KernelError> {
    let mut states = Vec::with_capacity(chain.len());
    for (i, s) in chain.iter().enumerate() {
        work.literal_prefixes = work.literal_prefixes.saturating_add(1);
        let st = &s.state;
        let prev = chain.get(i + 1).map(|p| &p.state);
        let mut leaf_kinds = None;
        let mut finding = if st.book_id != book.book_id || st.branch_id != Id128::TRUNK {
            Some("the state names another book or branch".to_string())
        } else if s.recorded_at <= st.through_seq {
            Some(format!(
                "recorded at {} but claims a prefix through {}",
                s.recorded_at.0, st.through_seq.0
            ))
        } else if !boundary_admitted(st, prev) {
            Some(boundary_finding(st, prev))
        } else {
            let mut counted = JournalReadWork::default();
            let read = Journal::read_with_boundaries_counted(
                db,
                book,
                Some(st.through_seq),
                st.evidence_after,
                st.access_after,
                &mut counted,
            );
            work.accumulate(counted);
            match read? {
                Err(r) => Some(r.message),
                Ok(journal) => {
                    leaf_kinds = Some(journal.leaf_kinds());
                    let expected = AccumulatorState::of_journal(&journal, st.prev_state_oid);
                    if expected == *st {
                        if let Err(refusal) = journal.verify_unchanged_at_counted(
                            db,
                            at,
                            &mut work.immutability_point_reads,
                        )? {
                            Some(refusal.message)
                        } else {
                            match load_unchanged_checkpoint(db, s, at)? {
                                Err(f) => Some(f),
                                Ok(stored_cp) => {
                                    let expected_totals = if stored_cp
                                        .checkpoint
                                        .body
                                        .totals_index_root
                                        .is_some()
                                    {
                                        match totals_key {
                                            None => Err(
                                                "its checkpoint commits a totals_index_root, which requires the book's totals key to recompute"
                                                    .to_string(),
                                            ),
                                            Some(k_book) => match compute_totals_root_for_leaves(
                                                db,
                                                book,
                                                journal.book_id,
                                                journal.branch_id,
                                                journal.through_seq,
                                                &journal.root(),
                                                &journal.leaves,
                                                k_book,
                                            )? {
                                                Ok(root) => Ok(Some(root)),
                                                Err(refusal) => Err(refusal.message),
                                            },
                                        }
                                    } else {
                                        Ok(None)
                                    };
                                    match expected_totals {
                                        Err(msg) => Some(msg),
                                        Ok(totals_root) => {
                                            let expected = expected_checkpoint(
                                                db,
                                                ctx,
                                                book,
                                                &journal,
                                                &s.oid,
                                                stored_cp
                                                    .checkpoint
                                                    .body
                                                    .time_evidence_oid
                                                    .is_some(),
                                                totals_root,
                                                signer,
                                            )?;
                                            (stored_cp.checkpoint != expected).then(|| {
                                                "its checkpoint is not what the journal and the book's key reproduce (signature, scope-index root, totals-index root, chain commitment, TimeEvidence, or statement)".to_string()
                                            })
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        Some(format!(
                            "recomputed {} leaves with root {} from the journal through {}; the state claims {} leaves with root {}",
                            expected.leaf_count,
                            hex(&expected.root),
                            st.through_seq.0,
                            st.leaf_count,
                            hex(&st.root)
                        ))
                    }
                }
            }
        };
        if finding.is_none()
            && let Some(prev) = chain.get(i + 1)
            && (prev.state.through_seq >= st.through_seq
                || prev.state.leaf_count > st.leaf_count
                || prev.recorded_at > st.through_seq)
        {
            finding = Some(format!(
                "does not extend its predecessor (through {}, {} leaves)",
                prev.state.through_seq.0, prev.state.leaf_count
            ));
        }
        states.push(StateCheck {
            oid: s.oid,
            through_seq: st.through_seq,
            leaf_count: st.leaf_count,
            recorded_at: s.recorded_at,
            evidence_after: st.evidence_after,
            access_after: st.access_after,
            leaf_kinds,
            finding,
        });
    }
    Ok(states)
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Admit the selected state's coverage chain, then read its journal prefix
/// and confirm it reproduces the state and remains unchanged at the head;
/// refusing (exit 8) when either check fails, so retained historical
/// versions cannot conceal a later rewrite while a new proof is issued.
pub(crate) fn supported<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    state: &AccumulatorState,
) -> Outcome<Journal> {
    supported_counted(db, book, state, &mut AccumulatorReadWork::default())
}

fn supported_counted<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    state: &AccumulatorState,
    work: &mut AccumulatorReadWork,
) -> Outcome<Journal> {
    let observed_at = db.frontier()?;
    if let Err(refusal) = admit_boundary_chain(db, book, state, observed_at)? {
        return Ok(Err(refusal));
    }
    let mut jwork = JournalReadWork::default();
    let read = Journal::read_with_boundaries_counted(
        db,
        book,
        Some(state.through_seq),
        state.evidence_after,
        state.access_after,
        &mut jwork,
    );
    work.accumulate(jwork);
    let journal = match read? {
        Ok(j) => j,
        Err(r) => return Ok(Err(r)),
    };
    if AccumulatorState::of_journal(&journal, state.prev_state_oid) != *state {
        return Ok(Err(Refusal::new(
            code::ACCUMULATOR_DRIFT,
            exit::VERIFICATION,
            format!(
                "the journal through {} does not reproduce the accumulator state",
                state.through_seq.0
            ),
            "FA-INV-14 (states are recomputed from the journal prefix)",
            "run `fa verify accumulator`; no proof is issued against an unsupported state",
        )));
    }
    if let Err(refusal) =
        journal.verify_unchanged_at_counted(db, observed_at, &mut work.immutability_point_reads)?
    {
        return Ok(Err(refusal));
    }
    Ok(Ok(journal))
}

/// The inclusion proof of entry `entry` against the journaled `state`.
pub fn prove_inclusion<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    state: &AccumulatorState,
    entry: VId,
    with_record: bool,
) -> Outcome<Vec<u8>> {
    let journal = match supported(db, book, state)? {
        Ok(j) => j,
        Err(r) => return Ok(Err(r)),
    };
    match journal.inclusion_proof(entry, with_record)? {
        Some(proof) => Ok(Ok(proof)),
        None => Ok(Err(Refusal::new(
            code::NOT_IN_PREFIX,
            exit::REFUSAL,
            format!(
                "entry {:032x} is not in the accumulator prefix through {}",
                entry.0, state.through_seq.0
            ),
            "plan §13.1 (inclusion is proved only within an authenticated prefix)",
            "checkpoint after the entry was recorded and prove against that state, with a consistency proof from the one you trust",
        ))),
    }
}

/// The consistency proof that the journaled state `new` extends `old`: a
/// journaled state's statement, or one a witness remembers signing (a
/// statement this book's history does not extend has no proof).
pub fn prove_consistency<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    old: &Statement,
    new: &AccumulatorState,
) -> Outcome<Vec<u8>> {
    let journal = match supported(db, book, new)? {
        Ok(j) => j,
        Err(r) => return Ok(Err(r)),
    };
    match journal.consistency_proof(old)? {
        Some(proof) => Ok(Ok(proof)),
        None => Ok(Err(Refusal::new(
            code::NOT_EXTENDED,
            exit::VERIFICATION,
            format!(
                "the state through {} does not extend the one through {}",
                new.through_seq.0, old.through_seq.0
            ),
            "FA-INV-14 (each AccumulatorState extends the previous)",
            "order the states by through_seq, and run `fa verify accumulator`",
        ))),
    }
}

/// Every leaf envelope of the journaled `state`'s prefix.
pub fn prove_prefix<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    state: &AccumulatorState,
) -> Outcome<Vec<u8>> {
    match supported(db, book, state)? {
        Ok(journal) => Ok(Ok(journal.prefix_proof()?)),
        Err(r) => Ok(Err(r)),
    }
}

/// The `ScopeIndexComplete` proof `request` asks for against the journaled
/// `state` (plan §13.1): one account's effective-day interval. Other scopes
/// are refused with FA-REF-126, naming the complete prefix as the honest
/// alternative. The proof is checked against the checkpoint beside `state`,
/// whose scope-index root it opens.
pub fn prove_scope<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    state: &AccumulatorState,
    request: &ScopeRequest,
) -> Outcome<Vec<u8>> {
    match supported(db, book, state)? {
        Ok(journal) => crate::scope::prove(&journal, request),
        Err(r) => Ok(Err(r)),
    }
}

/// The balance-recomputation proof of (account, unit) — posted debits and
/// credits through the inclusive civil-day cutoff, or every effective day —
/// against the journaled `state`. Versioned automatically: the exact v1
/// bytes when the cell has no migration candidates, otherwise the v2 format
/// that authenticates each run's visibility, since a v1 verifier cannot
/// (fa-e00); see [`crate::migration_balance::prove_balance`].
pub fn prove_balance<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    state: &AccumulatorState,
    account: VId,
    unit: u32,
    effective_through: Option<i32>,
) -> Outcome<Vec<u8>> {
    crate::migration_balance::prove_balance(db, book, state, account, unit, effective_through)
}

/// What an evidence bundle against the journaled `state` is assembled over
/// (plan §13.2): the journal prefix and the checkpoint beside the state.
/// The checkpoint is recomputed from the journal and the book's key first,
/// and refused (FA-REF-127) when the store holds anything else, so a bundle
/// never carries a checkpoint the journal does not reproduce. The caller
/// assembles it with [`crate::bundle::assemble`], reading each cited
/// document as the producing capability may see it
/// (`fa_journal::read_document_for`).
pub fn bundle_basis<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    state: &StoredState,
    signer: &dyn CheckpointSigner,
) -> Outcome<(Journal, StoredCheckpoint)> {
    bundle_basis_with_totals(db, ctx, book, state, signer, None)
}

/// [`bundle_basis`] with optional book totals key `K_book` (`fa-r8zg.55`),
/// required when the selected state's checkpoint is minor 1.
pub fn bundle_basis_with_totals<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    state: &StoredState,
    signer: &dyn CheckpointSigner,
    totals_key: Option<&[u8; 32]>,
) -> Outcome<(Journal, StoredCheckpoint)> {
    let journal = match supported(db, book, &state.state)? {
        Ok(journal) => journal,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let checkpoint =
        match checkpoint_for_journal(db, ctx, book, state, signer, &journal, totals_key)? {
            Ok(c) => c,
            Err(r) => return Ok(Err(r)),
        };
    Ok(Ok((journal, checkpoint)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(evidence_after: Option<u64>) -> AccumulatorState {
        // The empty prefix: no peaks, and the root the verifier expects.
        let journal = Journal::from_records(Id128([7; 16]), CommitSeq(9), Vec::new()).unwrap();
        AccumulatorState {
            evidence_after: evidence_after.map(CommitSeq),
            ..AccumulatorState::of_journal(&journal, Some(Oid([3; 32])))
        }
    }

    /// A minor 0 state keeps its exact bytes; a minor 1 state appends its
    /// boundary; the independent verifier accepts both, and both decoders
    /// refuse a boundary outside `1..=through_seq`.
    #[test]
    fn the_boundary_is_an_additive_minor_both_implementations_read() {
        let entries_only = state(None);
        let old = entries_only.canonical_bytes().unwrap();
        assert_eq!(old[2..4], STATE_SCHEMA_MINOR.to_le_bytes());
        assert_eq!(AccumulatorState::decode(&old).unwrap(), entries_only);
        fa_verify::verify_state(&old).expect("minor 0 verifies");

        let bounded = state(Some(4));
        let new = bounded.canonical_bytes().unwrap();
        assert_eq!(new[2..4], STATE_SCHEMA_MINOR_BOUNDARY.to_le_bytes());
        assert_eq!(new[4..new.len() - 8], old[4..]);
        assert_eq!(new[new.len() - 8..], 4u64.to_le_bytes());
        assert_eq!(AccumulatorState::decode(&new).unwrap(), bounded);
        let outsider = fa_verify::verify_state(&new).expect("minor 1 verifies");
        assert_eq!(outsider.oid, state_oid(&new).0);

        for boundary in [0, 10] {
            let bytes = state(Some(boundary)).canonical_bytes().unwrap();
            assert!(AccumulatorState::decode(&bytes).is_err(), "{boundary}");
            assert!(fa_verify::verify_state(&bytes).is_err(), "{boundary}");
        }
        let mut unknown = new;
        unknown[2] = 3;
        assert!(AccumulatorState::decode(&unknown).is_err());
    }

    #[test]
    fn access_coverage_is_an_additive_minor_with_bounded_coordinates() {
        let legacy = state(Some(4));
        let old = legacy.canonical_bytes().unwrap();
        let current = AccumulatorState {
            access_after: Some(CommitSeq(7)),
            ..legacy.clone()
        };
        let bytes = current.canonical_bytes().unwrap();
        assert_eq!(bytes[2..4], STATE_SCHEMA_MINOR_ACCESS.to_le_bytes());
        assert_eq!(bytes[4..bytes.len() - 8], old[4..]);
        assert_eq!(bytes[bytes.len() - 8..], 7u64.to_le_bytes());
        assert_eq!(AccumulatorState::decode(&bytes).unwrap(), current);
        assert_eq!(
            fa_verify::verify_state(&bytes).unwrap().oid,
            current.oid().unwrap().0
        );
        for access in [0, 3, 10] {
            let invalid = AccumulatorState {
                access_after: Some(CommitSeq(access)),
                ..legacy.clone()
            }
            .canonical_bytes()
            .unwrap();
            assert!(AccumulatorState::decode(&invalid).is_err(), "{access}");
            assert!(fa_verify::verify_state(&invalid).is_err(), "{access}");
        }
        let without_evidence = AccumulatorState {
            access_after: Some(CommitSeq(7)),
            ..state(None)
        }
        .canonical_bytes()
        .unwrap();
        assert!(AccumulatorState::decode(&without_evidence).is_err());
        assert!(fa_verify::verify_state(&without_evidence).is_err());
    }

    #[test]
    fn access_boundary_is_derived_once_and_never_downgraded_or_moved() {
        let entries = state(None);
        let evidence = state(Some(4));
        let fresh = AccumulatorState {
            access_after: Some(FIRST_COMMIT),
            ..state(Some(1))
        };
        assert!(boundary_admitted(&fresh, None));
        assert_eq!(chained_access_boundary(None), FIRST_COMMIT);
        assert_eq!(chained_access_boundary(Some(&entries)), entries.through_seq);
        assert_eq!(
            chained_access_boundary(Some(&evidence)),
            evidence.through_seq
        );
        let from_entries_only = AccumulatorState {
            evidence_after: Some(entries.through_seq),
            access_after: Some(entries.through_seq),
            ..entries.clone()
        };
        assert!(boundary_admitted(&from_entries_only, Some(&entries)));
        let upgraded = AccumulatorState {
            access_after: Some(evidence.through_seq),
            ..evidence.clone()
        };
        assert!(boundary_admitted(&upgraded, Some(&evidence)));
        assert!(boundary_admitted(&upgraded, Some(&upgraded)));
        assert!(!boundary_admitted(&evidence, Some(&upgraded)));
        assert!(!boundary_admitted(&entries, Some(&upgraded)));
        for access in [1, 8, 10] {
            let moved = AccumulatorState {
                access_after: Some(CommitSeq(access)),
                ..upgraded.clone()
            };
            assert!(!boundary_admitted(&moved, Some(&upgraded)), "{access}");
        }
        assert!(!boundary_admitted(&upgraded, None));
    }

    /// The boundary is a property of the chain: the first commit for the
    /// first state, the predecessor's sequence after an entries-only state,
    /// and otherwise inherited. An entries-only state never follows a
    /// bounded one, and no other boundary is admitted.
    #[test]
    fn the_chain_admits_exactly_one_boundary_per_state() {
        let legacy = state(None);
        let bounded = state(Some(4));
        assert_eq!(chained_boundary(None), FIRST_COMMIT);
        assert_eq!(chained_boundary(Some(&legacy)), legacy.through_seq);
        assert_eq!(chained_boundary(Some(&bounded)), CommitSeq(4));

        assert!(boundary_admitted(&state(Some(1)), None));
        assert!(boundary_admitted(&state(None), None));
        assert!(!boundary_admitted(&state(Some(2)), None));
        assert!(boundary_admitted(&state(Some(9)), Some(&legacy)));
        assert!(boundary_admitted(&state(None), Some(&legacy)));
        assert!(!boundary_admitted(&state(Some(8)), Some(&legacy)));
        assert!(boundary_admitted(&state(Some(4)), Some(&bounded)));
        assert!(!boundary_admitted(&state(Some(5)), Some(&bounded)));
        assert!(!boundary_admitted(&state(None), Some(&bounded)));
    }

    #[test]
    fn carried_checkpoint_rejects_new_record_with_corrupt_digest_mirror() {
        let runtime = asupersync::runtime::RuntimeBuilder::new()
            .build()
            .expect("runtime");
        let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let mut db = runtime
            .block_on(Database::open_memory(
                &ctx.commit(),
                fgdb::DatabaseKeys::new(
                    [0x51; 32],
                    fgdb_types::ids::DatabaseSecurityNamespaceId([0x52; 32]),
                    [0x53; 32],
                ),
            ))
            .expect("db");
        let units = fa_money::UnitRegistry::with_defaults();
        let usd = units.lookup("USD").expect("USD");
        let calendar = fa_time::FiscalCalendar::monthly("cal", 1, 1).expect("cal");
        let book_id = Id128([0x54; 16]);
        let spec = fa_journal::genesis::BookSpec {
            book_id,
            name: "Carried Digest Test".into(),
            base_unit: usd,
            calendar: calendar.clone(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        };
        let symbols = fa_model::SymbolTable::compiled();
        runtime
            .block_on(fa_journal::create_book(
                &mut db, &ctx, &spec, &units, &symbols,
            ))
            .expect("create_book");
        let book = BookContext {
            book_id,
            calendar,
            units,
            seal_key: fa_model::SealKey([0x55; 32]),
            symbols,
        };
        let signer = crate::sign::SigningKey::from_seed(&[0x56; 32]);
        let mut memo = CarriedAccumulator::default();

        // First checkpoint seeds the carried memo.
        let (first, _) = runtime
            .block_on(checkpoint_carried_counted(
                &mut db, &ctx, &book, &signer, &mut memo,
            ))
            .expect("kernel");
        first.expect("first checkpoint");

        let plant_receipt =
            |db: &mut Database<fgdb::MemVfs>, vid: VId, doc: u8, bad_digest: bool| {
                let event = fa_journal::custody::CustodyEvent {
                    book_id,
                    document_oid: Oid([doc; 32]),
                    index: 0,
                    prev_digest: [0; 32],
                    body: fa_journal::custody::CustodyBody::Receipt {
                        source: fa_model::IntakeSource::Email {
                            message_id: format!("msg-{doc}"),
                        },
                        received_by: VId(7),
                        digest_at_receipt: [doc ^ 0xff; 32],
                        run_ref: None,
                    },
                };
                let payload = event.canonical_bytes().expect("payload");
                let digest = if bad_digest {
                    [0xde; 32]
                } else {
                    event.digest().expect("digest")
                };
                let mut props = vec![
                    (
                        property::FA_PAYLOAD,
                        CanonicalScalar::bytes(payload).expect("payload scalar"),
                    ),
                    (
                        property::FA_DIGEST,
                        CanonicalScalar::bytes(digest.to_vec()).expect("digest scalar"),
                    ),
                    (
                        property::BOOK_ID,
                        CanonicalScalar::bytes(book_id.0.to_vec()).expect("book scalar"),
                    ),
                ];
                props.sort_by_key(|(k, _)| k.0);
                let mut batch = WriteBatch::new(relation::DERIVED_FROM);
                batch.create_vertex(vid, vec![label::IMPORT_RECEIPT], props);
                runtime
                    .block_on(db.write(&ctx.commit(), batch))
                    .expect("write receipt");
            };

        // Positive control: a well-formed new receipt uses the carried fast path.
        plant_receipt(&mut db, VId(201), 1, false);
        let (second, work_ok) = runtime
            .block_on(checkpoint_carried_counted(
                &mut db, &ctx, &book, &signer, &mut memo,
            ))
            .expect("kernel");
        let second = second.expect("second checkpoint");
        assert_eq!(second.stored.state.leaf_count, 1);
        assert_eq!(work_ok.journal_full_reads, 0);
        assert_eq!(work_ok.shared_prefixes, 1);

        // Negative control: a new receipt with a corrupted FA_DIGEST mirror must
        // fall back to literal verification and be refused with ACCUMULATOR_DRIFT
        // instead of publishing a corrupt checkpoint via the carried fast path.
        plant_receipt(&mut db, VId(202), 2, true);
        let (third, work_bad) = runtime
            .block_on(checkpoint_carried_counted(
                &mut db, &ctx, &book, &signer, &mut memo,
            ))
            .expect("kernel");
        let refusal = third.expect_err("corrupt FA_DIGEST must be refused");
        assert_eq!(refusal.code, code::ACCUMULATOR_DRIFT);
        assert_eq!(refusal.exit, exit::VERIFICATION);
        assert!(refusal.message.contains("rewritten or missing digest"));
        assert!(work_bad.journal_full_reads > 0);
        assert!(
            verify_accumulator(&db, &ctx, &book, &signer)
                .expect("verify")
                .is_green()
        );
    }

    #[test]
    fn chain_commitment_fallback_is_indexed_constant_work_and_matches_entry_oracle() {
        let runtime = asupersync::runtime::RuntimeBuilder::new()
            .build()
            .expect("runtime");
        let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let vfs = fgdb::MemVfs::new().expect("mem vfs");
        let keys = fgdb::DatabaseKeys::new(
            [0x61; 32],
            fgdb_types::ids::DatabaseSecurityNamespaceId([0x62; 32]),
            [0x63; 32],
        );
        let mut db = runtime
            .block_on(Database::create_with_vfs(
                &ctx.commit(),
                vfs.clone(),
                vfs.database_dir(),
                keys.clone(),
            ))
            .expect("db");
        let units = fa_money::UnitRegistry::with_defaults();
        let usd = units.lookup("USD").expect("USD");
        let calendar = fa_time::FiscalCalendar::monthly("cal", 1, 1).expect("cal");
        let book_id = Id128([0x64; 16]);
        let spec = fa_journal::genesis::BookSpec {
            book_id,
            name: "Chain Commitment Indexed Test".into(),
            base_unit: usd,
            calendar: calendar.clone(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        };
        let symbols = fa_model::SymbolTable::compiled();
        runtime
            .block_on(fa_journal::create_book(
                &mut db, &ctx, &spec, &units, &symbols,
            ))
            .expect("create_book");
        let book = BookContext {
            book_id,
            calendar,
            units,
            seal_key: fa_model::SealKey([0x65; 32]),
            symbols,
        };
        let signer = crate::sign::SigningKey::from_seed(&[0x66; 32]);

        // Populate 40 vertices so an unindexed full-DB scan exceeds a 4-record cap.
        for i in 0u64..40 {
            let mut batch = WriteBatch::new(relation::IN_BOOK);
            batch.create_vertex(
                VId(10_000 + u128::from(i)),
                vec![label::DOCUMENT],
                vec![(
                    property::NAME,
                    CanonicalScalar::Int(i64::try_from(i).unwrap()),
                )],
            );
            runtime
                .block_on(db.write(&ctx.commit(), batch))
                .expect("write extra vertex");
        }
        let mut memo = CarriedAccumulator::default();
        let cp = runtime
            .block_on(checkpoint_carried(&mut db, &ctx, &book, &signer, &mut memo))
            .expect("checkpoint kernel")
            .expect("checkpoint admitted");
        assert!(memo.state.is_some(), "warm checkpoint must populate memo");
        let frontier = db.frontier().expect("frontier");

        // Tight record budget (4 << 40+ vertices): the indexed Book fallback must
        // succeed at origin, genesis, and frontier, matching both `marker_at` and
        // the legacy unindexed Entry-count oracle byte-for-byte.
        let tight = GqlQueryPolicy::new(4, 1, 1 << 20, 1 << 20);
        let wide = GqlQueryPolicy::new(1 << 20, 1, 1 << 24, 1 << 20);
        const LEGACY_ORACLE: &str =
            "MATCH (n:Entry) FOR SYSTEM_TIME AS OF SEQ $at RETURN COUNT(*) AS c";
        for at in [
            CommitSeq(0),
            CommitSeq(1),
            cp.stored.state.through_seq,
            frontier,
        ] {
            let indexed = chain_commitment_certified_with_policy(&db, &ctx, &book, at, tight)
                .expect("indexed Book fallback must stay within 4 snapshot records");
            let params = GqlParameters::new().with_uint64("at", at.0).unwrap();
            let (_, oracle_cert) = db
                .execute_certified(
                    &ctx.query(),
                    LEGACY_ORACLE,
                    &params,
                    book.symbols.clone(),
                    wide,
                )
                .expect("legacy oracle");
            assert_eq!(indexed, oracle_cert.snapshot_identity.0, "seq {}", at.0);
            if at.0 > 0 {
                let marker = fa_journal::rows::marker_at(&db, at)
                    .expect("marker read")
                    .expect("retained marker");
                assert_eq!(indexed, marker.marker_oid.0, "marker seq {}", at.0);
            }
        }

        // Planted negative control 1: a scan that must read every Document blows
        // past the exact same 4-record budget, proving our test catches an O(|V|)
        // regression. A bare label count is no control: the substrate may answer
        // it from snapshot metadata without reading a row.
        const UNINDEXED_SCAN: &str = "MATCH (n:Document) FOR SYSTEM_TIME AS OF SEQ $at WHERE n.name >= 0 RETURN COUNT(*) AS c";
        let params = GqlParameters::new().with_uint64("at", frontier.0).unwrap();
        let scan_err = db
            .execute_certified(
                &ctx.query(),
                UNINDEXED_SCAN,
                &params,
                book.symbols.clone(),
                tight,
            )
            .expect_err("unindexed Document scan must exceed 4-record cap on 40+ vertices");
        assert!(
            matches!(
                scan_err,
                QueryError::Aggregate(fgdb_gql::GqlQueryError::Rows(_))
            ),
            "expected row/record budget error from the scan, got {scan_err:?}"
        );

        // Planted negative control 2: a sequence beyond the frontier maps to
        // `KernelError::Read`, never `KernelError::Corrupt`.
        let future = CommitSeq(frontier.0 + 1);
        let future_err = chain_commitment_certified_with_policy(&db, &ctx, &book, future, tight)
            .expect_err("future sequence must fail");
        assert!(
            matches!(future_err, KernelError::Read(_)),
            "future sequence must preserve KernelError::Read, got {future_err:?}"
        );

        // Planted negative control 3: mid-query cancellation through a real
        // cancelled QueryCx maps to `KernelError::Txn(WriteTxnError::Interrupted(_))`,
        // never `KernelError::Corrupt`.
        let cancel_root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        cancel_root.set_cancel_requested(true);
        let cancel_ctx = PurposeContexts::narrow_runtime_root(&cancel_root);
        let cancelled =
            chain_commitment_certified_with_policy(&db, &cancel_ctx, &book, frontier, tight)
                .expect_err("cancelled QueryCx must fail");
        assert!(
            matches!(cancelled, KernelError::Txn(WriteTxnError::Interrupted(_))),
            "cancellation must not be reported as Corrupt, got {cancelled:?}"
        );

        // End-to-end retired-delta fallback on reopen: `marker_at` returns
        // `DeltaCursorRetired`, so `chain_commitment` and `verify_accumulator`
        // must both succeed via the indexed fallback with identical commitment.
        let expected_before_reopen =
            chain_commitment(&db, &ctx, &book, cp.stored.state.through_seq)
                .expect("commitment before reopen");
        drop(db);
        let mut reopened = runtime
            .block_on(Database::open_with_vfs(
                &ctx.commit(),
                vfs.clone(),
                vfs.database_dir(),
                keys,
            ))
            .expect("reopen db");
        assert!(
            matches!(
                fa_journal::rows::marker_at(&reopened, cp.stored.state.through_seq),
                Err(KernelError::Read(
                    fgdb::ReadError::DeltaCursorRetired { .. }
                ))
            ),
            "reopened book must exercise DeltaCursorRetired fallback"
        );
        let after_reopen = chain_commitment(&reopened, &ctx, &book, cp.stored.state.through_seq)
            .expect("reopened chain commitment");
        assert_eq!(after_reopen, expected_before_reopen);
        assert!(
            verify_accumulator(&reopened, &ctx, &book, &signer)
                .expect("verify reopened")
                .is_green()
        );

        // With the pre-reopen memo still live, advancing past a retired delta
        // window must fall back cleanly to the literal checkpoint path instead of
        // failing with DeltaCursorRetired.
        let mut post_reopen = WriteBatch::new(relation::IN_BOOK);
        post_reopen.create_vertex(VId(20_000), vec![label::DOCUMENT], Vec::new());
        runtime
            .block_on(reopened.write(&ctx.commit(), post_reopen))
            .expect("write after reopen");
        let cp2 = runtime
            .block_on(checkpoint_carried(
                &mut reopened,
                &ctx,
                &book,
                &signer,
                &mut memo,
            ))
            .expect("checkpoint_carried after reopen must fall back cleanly")
            .expect("second checkpoint admitted");
        assert!(cp2.stored.state.through_seq > cp.stored.state.through_seq);
        assert!(
            verify_accumulator(&reopened, &ctx, &book, &signer)
                .expect("verify second reopened checkpoint")
                .is_green()
        );
    }
}
