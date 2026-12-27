//! Transactional document-number and rule-derivation place claims (`fa-r8zg.38`).
//!
//! Each canonical [`DocumentIdentity`] maps deterministically to one claim
//! vertex (`label::INTENT_OUTCOME` with payload magic `FA-DOC-CLAIM-V1\0`).
//! Inside a posting `WriteTxn`, reading and atomically creating/CAS-updating
//! that vertex guarantees First-Committer-Wins exclusivity across concurrent
//! principals, while [`verify_document_claims`] independently refolds every
//! claim from the immutable journal (FA-INV-04).

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_model::symbols::{label, property, relation};
use fa_model::{
    DocumentClaimExtension, DocumentIdentity, DocumentPlaceAction, Entry, EntryClass, EntryOrigin,
    EntryPayload, EntryRef, Id128, Reader, SupersessionKind, Writer,
};
use fa_money::{Amount, UnitId};
use fgdb::{Database, WriteBatch, WriteMismatchPolicy, WriteTxn, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::genesis::BookContext;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{ScalarReads, scalar_bytes};

/// Payload magic distinguishing document-claim vertices under `label::INTENT_OUTCOME`.
pub const DOC_CLAIM_MAGIC: &[u8; 16] = b"FA-DOC-CLAIM-V1\0";
const DOC_CLAIM_VERSION: u16 = 1;
/// Entries one document records, corrections included. The claim is one stored
/// row of at most 16 KiB, and the engine writes nine bytes for every eight of a
/// byte value, which leaves the claim 14,487. A place and the reversal that
/// empties it take 256. Each live entry keeps room for its reversal, so a full
/// document can still be taken out of the books (see [`check_transition`]).
const MAX_ENTRIES_PER_CLAIM: usize = 112;

/// One place under a claimed document number or `(event, rule_name)` pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPlace {
    /// Immutable first entry that opened this place (anchor for `--in-addition-to` retry keys).
    pub first_entry: EntryRef,
    /// Currently live entry occupying this place, if any.
    pub live_entry: Option<EntryRef>,
    /// Index of the child place opened via `--in-addition-to`, if any (at most one).
    pub followed_by: Option<u32>,
    /// Reversal entry that most recently emptied this place (cleared once refilled/undone).
    pub emptied_by: Option<EntryRef>,
    /// Chronological entries that have occupied this place.
    pub history: Vec<EntryRef>,
}

/// Record of a reversal that emptied a place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredReversal {
    pub reversal: EntryRef,
    pub place_idx: u32,
    pub target: EntryRef,
    pub consumed: bool,
}

/// Complete place state stored on a document-claim vertex and recomputed by
/// [`verify_document_claims`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentClaimState {
    pub book: Id128,
    pub identity_digest: [u8; 32],
    pub places: Vec<StoredPlace>,
    pub reversals: Vec<StoredReversal>,
}

impl DocumentClaimState {
    #[must_use]
    pub fn empty(book: Id128, identity_digest: [u8; 32]) -> Self {
        Self {
            book,
            identity_digest,
            places: Vec::new(),
            reversals: Vec::new(),
        }
    }

    #[must_use]
    pub fn place_of_entry(&self, vid: VId) -> Option<usize> {
        self.places
            .iter()
            .position(|p| p.history.iter().any(|e| e.vid == vid))
    }

    #[must_use]
    pub fn live_entries(&self) -> Vec<EntryRef> {
        self.places.iter().filter_map(|p| p.live_entry).collect()
    }

    /// Every entry that ever took a place, and every reversal that emptied one.
    fn recorded(&self) -> usize {
        self.reversals.len() + self.places.iter().map(|p| p.history.len()).sum::<usize>()
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::new();
        w.fixed(DOC_CLAIM_MAGIC)
            .u16(DOC_CLAIM_VERSION)
            .u16(0)
            .fixed(&self.book.0)
            .fixed(&self.identity_digest);
        let p_len = u32::try_from(self.places.len())
            .map_err(|_| KernelError::Corrupt("document claim place count overflow".into()))?;
        w.u32(p_len);
        for place in &self.places {
            place.first_entry.encode(&mut w);
            w.opt(place.live_entry.as_ref(), |w, e| e.encode(w));
            w.opt(place.followed_by.as_ref(), |w, idx| {
                w.u32(*idx);
            });
            w.opt(place.emptied_by.as_ref(), |w, e| e.encode(w));
            let h_len = u32::try_from(place.history.len())
                .map_err(|_| KernelError::Corrupt("document claim history overflow".into()))?;
            w.u32(h_len);
            for h in &place.history {
                h.encode(&mut w);
            }
        }
        let r_len = u32::try_from(self.reversals.len())
            .map_err(|_| KernelError::Corrupt("document claim reversal count overflow".into()))?;
        w.u32(r_len);
        for rev in &self.reversals {
            rev.reversal.encode(&mut w);
            w.u32(rev.place_idx);
            rev.target.encode(&mut w);
            w.bool(rev.consumed);
        }
        Ok(w.finish()?)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(bytes);
        let err = |e: fa_model::DecodeError| KernelError::Corrupt(format!("document claim: {e}"));
        if r.fixed::<16>("doc_claim.magic").map_err(err)? != *DOC_CLAIM_MAGIC
            || r.u16("doc_claim.version").map_err(err)? != DOC_CLAIM_VERSION
            || r.u16("doc_claim.flags").map_err(err)? != 0
        {
            return Err(KernelError::Corrupt("document claim header invalid".into()));
        }
        let book = Id128(r.fixed::<16>("doc_claim.book").map_err(err)?);
        let identity_digest = r.fixed::<32>("doc_claim.identity").map_err(err)?;
        let p_len = usize::try_from(r.u32("doc_claim.places.len").map_err(err)?)
            .map_err(|_| KernelError::Corrupt("document claim places count".into()))?;
        if p_len > MAX_ENTRIES_PER_CLAIM {
            return Err(KernelError::Corrupt("document claim places bound".into()));
        }
        let mut places = Vec::with_capacity(p_len);
        for _ in 0..p_len {
            let first_entry = EntryRef::decode(&mut r).map_err(err)?;
            let live_entry = r
                .opt("doc_claim.live", |r| EntryRef::decode(r))
                .map_err(err)?;
            let followed_by = r
                .opt("doc_claim.followed", |r| r.u32("doc_claim.followed.idx"))
                .map_err(err)?;
            let emptied_by = r
                .opt("doc_claim.emptied", |r| EntryRef::decode(r))
                .map_err(err)?;
            let h_len = usize::try_from(r.u32("doc_claim.history.len").map_err(err)?)
                .map_err(|_| KernelError::Corrupt("document claim history count".into()))?;
            if h_len > MAX_ENTRIES_PER_CLAIM {
                return Err(KernelError::Corrupt("document claim history bound".into()));
            }
            let mut history = Vec::with_capacity(h_len);
            for _ in 0..h_len {
                history.push(EntryRef::decode(&mut r).map_err(err)?);
            }
            places.push(StoredPlace {
                first_entry,
                live_entry,
                followed_by,
                emptied_by,
                history,
            });
        }
        let r_len = usize::try_from(r.u32("doc_claim.reversals.len").map_err(err)?)
            .map_err(|_| KernelError::Corrupt("document claim reversals count".into()))?;
        if r_len > MAX_ENTRIES_PER_CLAIM {
            return Err(KernelError::Corrupt(
                "document claim reversals bound".into(),
            ));
        }
        let mut reversals = Vec::with_capacity(r_len);
        for _ in 0..r_len {
            let reversal = EntryRef::decode(&mut r).map_err(err)?;
            let place_idx = r.u32("doc_claim.rev.place_idx").map_err(err)?;
            let target = EntryRef::decode(&mut r).map_err(err)?;
            let consumed = r.bool("doc_claim.rev.consumed").map_err(err)?;
            reversals.push(StoredReversal {
                reversal,
                place_idx,
                target,
                consumed,
            });
        }
        r.finish().map_err(err)?;
        // A place is live or emptied, never both or neither, and every index
        // names a stored place: the place law relies on all three.
        let stored = |at: u32| usize::try_from(at).is_ok_and(|at| at < places.len());
        if places.iter().any(|place| {
            place.live_entry.is_some() == place.emptied_by.is_some()
                || place.history.first() != Some(&place.first_entry)
                || place.followed_by.is_some_and(|at| !stored(at))
        }) || reversals.iter().any(|record| !stored(record.place_idx))
        {
            return Err(KernelError::Corrupt(
                "document claim places contradict each other".into(),
            ));
        }
        Ok(Self {
            book,
            identity_digest,
            places,
            reversals,
        })
    }
}

#[derive(Clone, Debug)]
enum EffectiveOp {
    Plain,
    InAdditionTo { target: EntryRef },
    AfterReversal { reversal: EntryRef },
    Replace { target: EntryRef },
    Reverse { target: EntryRef },
    UndoReversal { reversal: EntryRef },
}

#[derive(Clone, Debug)]
enum ResolvedOp {
    Known(EffectiveOp),
    ReversalOf { target: EntryRef },
}

fn finalize_op(state: &DocumentClaimState, op: ResolvedOp) -> EffectiveOp {
    match op {
        ResolvedOp::Known(eff) => eff,
        ResolvedOp::ReversalOf { target } => {
            if state.reversals.iter().any(|r| r.reversal == target) {
                EffectiveOp::UndoReversal { reversal: target }
            } else {
                EffectiveOp::Reverse { target }
            }
        }
    }
}

fn claim_refusal(message: impl Into<String>, fix: impl Into<String>) -> Refusal {
    Refusal::new(
        code::IDEMPOTENCY_CONFLICT,
        exit::CONFLICT,
        message.into(),
        "fa-r8zg.38 (document-number and rule-event claim place law)",
        fix.into(),
    )
}

fn decode_claim_scalar(
    scalar: Option<&CanonicalScalar>,
    book: Id128,
    identity_digest: [u8; 32],
) -> Result<DocumentClaimState, KernelError> {
    match scalar {
        None => Ok(DocumentClaimState::empty(book, identity_digest)),
        Some(CanonicalScalar::Bytes(raw)) => {
            let state = DocumentClaimState::decode(raw.as_slice())?;
            if state.book != book || state.identity_digest != identity_digest {
                return Err(KernelError::Corrupt(
                    "document claim vertex book/identity digest mismatch".into(),
                ));
            }
            Ok(state)
        }
        Some(_) => Err(KernelError::Corrupt(
            "document claim vertex payload is not bytes".into(),
        )),
    }
}

/// The kernel's own reversal of an accrual when its period is over. It ends
/// the accrual's effect; it does not say the document was entered wrongly, so
/// it empties no place, and undoing it fills none.
pub(crate) fn is_scheduled_reversal(proposal: &EntryPayload) -> bool {
    proposal.supersession.iter().any(|link| {
        link.kind == SupersessionKind::Reverses
            && link.reason_code == fa_registry::reason_codes::SCHEDULED_ACCRUAL_REVERSAL
    })
}

/// Walk `Replaces`/`Reverses` supersession ancestry from `start_vid` (reading
/// via `txn`) to find the claimed [`DocumentIdentity`] of a reversed or
/// replaced entry. Other supersession edges (`Reclassifies`, `Revises`,
/// `Restates`) do not inherit a document place, and neither does anything
/// behind a scheduled reversal.
fn ancestor_identity_in_txn<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    start_vid: VId,
) -> Result<Option<DocumentIdentity>, KernelError> {
    ancestor_identity(start_vid, |vid| match txn.vertex(db, vid)? {
        Some(row) if row.labels.contains(&label::ENTRY) => {
            Ok(Some(crate::entry_storage::decode_staged(txn, db, &row)?))
        }
        _ => Ok(None),
    })
}

fn ancestor_identity(
    start_vid: VId,
    mut read: impl FnMut(VId) -> Result<Option<Entry>, KernelError>,
) -> Result<Option<DocumentIdentity>, KernelError> {
    let mut current = start_vid;
    let mut seen = BTreeSet::new();
    while seen.insert(current) {
        let Some(entry) = read(current)? else {
            return Ok(None);
        };
        if is_scheduled_reversal(&entry.proposal) {
            return Ok(None);
        }
        if let Some(ext) = entry.proposal.document_claim()?
            && ext.identity.has_claim_place()
        {
            return Ok(Some(ext.identity));
        }
        if let Some(link) = entry.proposal.supersession.iter().find(|s| {
            matches!(
                s.kind,
                SupersessionKind::Replaces | SupersessionKind::Reverses
            )
        }) {
            current = link.target.vid;
        } else {
            break;
        }
    }
    Ok(None)
}

fn resolve_effective_in_txn<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    proposal: &EntryPayload,
) -> Outcome<Option<(DocumentIdentity, ResolvedOp)>> {
    // An extension that only stores why a duplicate was allowed names no
    // document, so it neither claims a place nor contradicts an inherited one.
    let ext = proposal
        .document_claim()?
        .filter(|ext| ext.identity != DocumentIdentity::Undeclared);

    // 1. Replacement keeps the target's place and cannot change document identity.
    if proposal.class == EntryClass::REPLACEMENT {
        let target = proposal
            .supersession
            .iter()
            .find(|s| s.kind == SupersessionKind::Replaces)
            .map(|s| s.target);
        if let Some(target_ref) = target {
            let target_claim = ancestor_identity_in_txn(txn, db, target_ref.vid)?;
            match (target_claim, ext) {
                (Some(target_id), Some(prop_ext)) => {
                    if !prop_ext.identity.has_claim_place()
                        || !target_id.same_claim(&prop_ext.identity, book.book_id)
                    {
                        return Ok(Err(claim_refusal(
                            format!(
                                "a replacement cannot become another document: the replaced entry is {}, and this one names {}",
                                target_id.label(),
                                prop_ext.identity.label()
                            ),
                            "reverse the entry, then enter the other document as itself",
                        )));
                    }
                    if prop_ext.action
                        != (DocumentPlaceAction::KeepPlace {
                            replaced: target_ref,
                        })
                    {
                        return Ok(Err(claim_refusal(
                            "a replacement keeps the place of the entry it replaces",
                            "leave the place out of the replacement",
                        )));
                    }
                    return Ok(Ok(Some((
                        target_id,
                        ResolvedOp::Known(EffectiveOp::Replace { target: target_ref }),
                    ))));
                }
                (Some(target_id), None) => {
                    return Ok(Ok(Some((
                        target_id,
                        ResolvedOp::Known(EffectiveOp::Replace { target: target_ref }),
                    ))));
                }
                (None, Some(prop_ext)) if prop_ext.identity.has_claim_place() => {
                    return Ok(Err(claim_refusal(
                        format!(
                            "a replacement cannot become another document: the replaced entry names none, and this one names {}",
                            prop_ext.identity.label()
                        ),
                        "reverse the entry, then enter the document under its number",
                    )));
                }
                (None, _) => return Ok(Ok(None)),
            }
        }
    }

    // 2. Reversal either empties a live place or undoes a recorded emptying reversal.
    if proposal.class == EntryClass::REVERSAL {
        if is_scheduled_reversal(proposal) {
            return Ok(Ok(None));
        }
        let target = proposal
            .supersession
            .iter()
            .find(|s| s.kind == SupersessionKind::Reverses)
            .map(|s| s.target);
        if let Some(target_ref) = target
            && let Some(target_id) = ancestor_identity_in_txn(txn, db, target_ref.vid)?
        {
            return Ok(Ok(Some((
                target_id,
                ResolvedOp::ReversalOf { target: target_ref },
            ))));
        }
        return Ok(Ok(None));
    }

    // 3. Ordinary posting carrying a DocumentClaimExtension.
    let Some(ext) = ext else {
        return Ok(Ok(None));
    };
    if !ext.identity.has_claim_place() {
        return Ok(Ok(None));
    }
    let op = match ext.action {
        DocumentPlaceAction::Plain => EffectiveOp::Plain,
        DocumentPlaceAction::InAdditionTo { target } => EffectiveOp::InAdditionTo { target },
        DocumentPlaceAction::AfterReversal { reversal } => EffectiveOp::AfterReversal { reversal },
        DocumentPlaceAction::KeepPlace { .. } => {
            return Ok(Err(claim_refusal(
                "only a replacement keeps the place of the entry it replaces",
                "leave the place out, or name it with --in-addition-to or --after-reversal",
            )));
        }
        DocumentPlaceAction::UndoReversal { .. } => {
            return Ok(Err(claim_refusal(
                "only the reversal of a reversal takes its document's place back",
                "leave the place out, or name it with --in-addition-to or --after-reversal",
            )));
        }
    };
    Ok(Ok(Some((ext.identity, ResolvedOp::Known(op)))))
}

/// Why a document's places cannot take an entry. The law judges the recorded
/// places alone; [`Blocked::refusal`] then says only what the caller may read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Blocked {
    /// A plain entry, and `holder` is live under the document.
    Held { holder: EntryRef },
    /// The place in question is empty since `reversal`. A `plain` command
    /// lacks only the flag that names it.
    Emptied { reversal: EntryRef, plain: bool },
    /// `named` has no place under this document.
    Stranger { named: EntryRef },
    /// `by` already follows the place of `named`.
    Followed { named: EntryRef, by: EntryRef },
    /// `live` fills the place that `reversal` had emptied.
    Refilled { reversal: EntryRef, live: EntryRef },
    /// A correction of `named`, whose place now holds `live`.
    NotLive { named: EntryRef, live: EntryRef },
    /// `holder` entered this number for another owner the legs also name.
    Elsewhere { holder: EntryRef },
    /// The document has as many entries as one claim can record.
    Full,
}

impl Blocked {
    /// The entry the law met and the caller did not name.
    const fn found(self) -> Option<EntryRef> {
        match self {
            Self::Held { holder } | Self::Elsewhere { holder } => Some(holder),
            Self::Emptied { reversal, .. } => Some(reversal),
            Self::Followed { by, .. } => Some(by),
            Self::Refilled { live, .. } | Self::NotLive { live, .. } => Some(live),
            Self::Stranger { .. } | Self::Full => None,
        }
    }

    /// The refusal, for a caller to whom `found` describes the entry the law
    /// met, or `None` when the caller may not read it: the document's own
    /// number is then all it is told (Doctrine 8). While an entry is live the
    /// one command offered is the one that shows it, because agents run what
    /// a refusal offers and nothing else here may post the document twice.
    fn refusal(self, document: &str, found: Option<&str>) -> Refusal {
        const ASK: &str = "ask someone who may read the whole book who entered it and when; if it was reversed since, they can enter it again, or name the reversal for --after-reversal <entry>";
        let show = |entry: EntryRef| format!("`fa entry show {:032x}` shows it", entry.vid.0);
        match (self, found) {
            // One text for all three: whether the document still stands is
            // for those who may read it.
            (Self::Held { .. } | Self::Emptied { .. } | Self::Elsewhere { .. }, None) => {
                claim_refusal(format!("{document} is already used in this book"), ASK)
            }
            (Self::Elsewhere { holder }, Some(found)) => claim_refusal(
                format!(
                    "{document} is already entered for another party or legal entity that these legs name: {found}"
                ),
                format!(
                    "{}. If they are two documents, give each an entry of its own",
                    show(holder)
                ),
            ),
            (Self::Held { holder }, Some(found)) => claim_refusal(
                format!("{document} is already entered: {found}"),
                format!(
                    "{}. A wrong entry is replaced or reversed; one that belongs beside it names the entry it follows with --in-addition-to <entry>",
                    show(holder)
                ),
            ),
            (Self::Emptied { reversal, plain }, Some(found)) => {
                let flag = format!("--after-reversal {:032x}", reversal.vid.0);
                let refusal = claim_refusal(
                    format!("{document} was entered before and reversed by {found}"),
                    if plain {
                        format!("add {flag} to the same command to enter it again")
                    } else {
                        format!("the document takes that empty place again with {flag}")
                    },
                );
                if plain {
                    refusal.rerun_with(vec![
                        "--after-reversal".to_string(),
                        format!("{:032x}", reversal.vid.0),
                    ])
                } else {
                    refusal
                }
            }
            (Self::Stranger { named }, _) => claim_refusal(
                format!("entry {:032x} holds no place under {document}", named.vid.0),
                "--in-addition-to names an entry of the same document, and --after-reversal the reversal that emptied its place",
            ),
            (Self::Followed { named, by }, Some(found)) => claim_refusal(
                format!(
                    "{document}: the entry after {:032x} is already there: {found}",
                    named.vid.0
                ),
                format!(
                    "{}. One that belongs after that entry names it with --in-addition-to <entry>",
                    show(by)
                ),
            ),
            (Self::Followed { named, .. }, None) => claim_refusal(
                format!(
                    "{document}: another entry already follows {:032x}",
                    named.vid.0
                ),
                ASK,
            ),
            (Self::Refilled { reversal, live }, Some(found)) => claim_refusal(
                format!(
                    "{document} was entered again after reversal {:032x}: {found}",
                    reversal.vid.0
                ),
                show(live),
            ),
            (Self::Refilled { reversal, .. }, None) => claim_refusal(
                format!(
                    "{document} was already entered again after reversal {:032x}",
                    reversal.vid.0
                ),
                ASK,
            ),
            (Self::NotLive { named, live }, Some(found)) => claim_refusal(
                format!(
                    "entry {:032x} is no longer the live entry of {document}: {found}",
                    named.vid.0
                ),
                format!("{}; correct that one", show(live)),
            ),
            (Self::NotLive { named, .. }, None) => claim_refusal(
                format!(
                    "entry {:032x} is no longer the live entry of {document}",
                    named.vid.0
                ),
                ASK,
            ),
            (Self::Full, _) => claim_refusal(
                format!(
                    "{document} has as many entries as one document can record ({MAX_ENTRIES_PER_CLAIM}, with a reversal for each live one)"
                ),
                "its live entries can still be reversed; enter anything further under a number of its own",
            ),
        }
    }
}

/// The place law of one document (bead fa-r8zg.38, item 3).
fn check_transition(state: &DocumentClaimState, op: &EffectiveOp) -> Result<(), Blocked> {
    let place_of = |named: EntryRef| {
        state
            .places
            .iter()
            .find(|place| place.history.contains(&named))
            .ok_or(Blocked::Stranger { named })
    };
    // One more entry, `live` of them then live, and a reversal for each.
    let room = |live: usize| {
        if state.recorded() + 1 + live <= MAX_ENTRIES_PER_CLAIM {
            Ok(())
        } else {
            Err(Blocked::Full)
        }
    };
    let live = state
        .places
        .iter()
        .filter(|p| p.live_entry.is_some())
        .count();
    let is_live = |named: EntryRef| {
        let place = place_of(named)?;
        match (place.live_entry, place.emptied_by) {
            (Some(live), _) if live == named => Ok(place),
            (Some(live), _) => Err(Blocked::NotLive { named, live }),
            (None, Some(reversal)) => Err(Blocked::Emptied {
                reversal,
                plain: false,
            }),
            (None, None) => Err(Blocked::Stranger { named }),
        }
    };
    match *op {
        EffectiveOp::Plain => {
            if let Some(holder) = state.places.iter().find_map(|place| place.live_entry) {
                return Err(Blocked::Held { holder });
            }
            match state.places.iter().find_map(|place| place.emptied_by) {
                Some(reversal) => Err(Blocked::Emptied {
                    reversal,
                    plain: true,
                }),
                None => Ok(()),
            }
        }
        EffectiveOp::InAdditionTo { target: named } => {
            let place = place_of(named)?;
            if let (None, Some(reversal)) = (place.live_entry, place.emptied_by) {
                return Err(Blocked::Emptied {
                    reversal,
                    plain: false,
                });
            }
            let follower = place
                .followed_by
                .and_then(|at| usize::try_from(at).ok())
                .and_then(|at| state.places.get(at));
            match follower.map(|place| (place.live_entry, place.emptied_by)) {
                Some((Some(by), _)) => Err(Blocked::Followed { named, by }),
                Some((None, Some(reversal))) => Err(Blocked::Emptied {
                    reversal,
                    plain: false,
                }),
                Some((None, None)) => Err(Blocked::Stranger { named }),
                None => room(live + 1),
            }
        }
        EffectiveOp::AfterReversal { reversal } | EffectiveOp::UndoReversal { reversal } => {
            let place = state
                .reversals
                .iter()
                .find(|record| record.reversal == reversal)
                .and_then(|record| usize::try_from(record.place_idx).ok())
                .and_then(|at| state.places.get(at))
                .ok_or(Blocked::Stranger { named: reversal })?;
            match (place.live_entry, place.emptied_by) {
                (Some(live), _) => Err(Blocked::Refilled { reversal, live }),
                (None, Some(last)) if last == reversal => room(live + 1),
                (None, Some(last)) => Err(Blocked::Emptied {
                    reversal: last,
                    plain: false,
                }),
                (None, None) => Err(Blocked::Stranger { named: reversal }),
            }
        }
        EffectiveOp::Replace { target } => {
            is_live(target)?;
            room(live)
        }
        // Its room was kept when `target` went live.
        EffectiveOp::Reverse { target } => is_live(target).map(|_| ()),
    }
}

fn apply_transition(
    state: &mut DocumentClaimState,
    op: &EffectiveOp,
    new_entry: EntryRef,
) -> Result<(), KernelError> {
    check_transition(state, op).map_err(|blocked| {
        KernelError::Corrupt(format!(
            "entry {:032x} cannot take a place of its document: {blocked:?}",
            new_entry.vid.0
        ))
    })?;
    match op {
        EffectiveOp::Plain => {
            state.places.push(StoredPlace {
                first_entry: new_entry,
                live_entry: Some(new_entry),
                followed_by: None,
                emptied_by: None,
                history: vec![new_entry],
            });
        }
        EffectiveOp::InAdditionTo { target } => {
            let pidx = state
                .place_of_entry(target.vid)
                .ok_or_else(|| KernelError::Corrupt("missing target place".into()))?;
            let new_idx = u32::try_from(state.places.len())
                .map_err(|_| KernelError::Corrupt("place index overflow".into()))?;
            state.places[pidx].followed_by = Some(new_idx);
            state.places.push(StoredPlace {
                first_entry: new_entry,
                live_entry: Some(new_entry),
                followed_by: None,
                emptied_by: None,
                history: vec![new_entry],
            });
        }
        EffectiveOp::AfterReversal { reversal } => {
            let rev = state
                .reversals
                .iter_mut()
                .find(|r| r.reversal == *reversal)
                .ok_or_else(|| KernelError::Corrupt("missing reversal record".into()))?;
            let pidx = usize::try_from(rev.place_idx)
                .map_err(|_| KernelError::Corrupt("reversal place_idx overflow".into()))?;
            rev.consumed = true;
            state.places[pidx].live_entry = Some(new_entry);
            state.places[pidx].emptied_by = None;
            state.places[pidx].history.push(new_entry);
        }
        EffectiveOp::Replace { target } => {
            let pidx = state
                .place_of_entry(target.vid)
                .ok_or_else(|| KernelError::Corrupt("missing replace target place".into()))?;
            state.places[pidx].live_entry = Some(new_entry);
            state.places[pidx].history.push(new_entry);
        }
        EffectiveOp::Reverse { target } => {
            let pidx = state
                .place_of_entry(target.vid)
                .ok_or_else(|| KernelError::Corrupt("missing reverse target place".into()))?;
            let pidx_u32 = u32::try_from(pidx)
                .map_err(|_| KernelError::Corrupt("place index overflow".into()))?;
            state.places[pidx].live_entry = None;
            state.places[pidx].emptied_by = Some(new_entry);
            state.reversals.push(StoredReversal {
                reversal: new_entry,
                place_idx: pidx_u32,
                target: *target,
                consumed: false,
            });
        }
        EffectiveOp::UndoReversal { reversal } => {
            let rev = state
                .reversals
                .iter_mut()
                .find(|r| r.reversal == *reversal)
                .ok_or_else(|| KernelError::Corrupt("missing undo reversal record".into()))?;
            let pidx = usize::try_from(rev.place_idx)
                .map_err(|_| KernelError::Corrupt("undo place_idx overflow".into()))?;
            rev.consumed = true;
            state.places[pidx].live_entry = Some(new_entry);
            state.places[pidx].emptied_by = None;
            state.places[pidx].history.push(new_entry);
        }
    }
    Ok(())
}

/// The document an entry names is the one its legs post: its legal entity is
/// one the legs post for and its party is on a leg, because the number is
/// unique within them. A rule derivation names the event its origin cites
/// (the rule's name is judged by `crate::rule::verify_rule_origin`). A
/// pending entry names no document: releasing it would leave the number taken.
fn names_what_it_posts(
    identity: &DocumentIdentity,
    proposal: &EntryPayload,
    leg_entities: &[Option<String>],
) -> Result<(), Refusal> {
    let replacement = proposal.class == EntryClass::REPLACEMENT;
    let refused = |message: String, fix: &str| {
        if replacement {
            claim_refusal(
                format!("a replacement cannot become another document: {message}"),
                "reverse the entry, then enter the other document as itself",
            )
        } else {
            Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                message,
                "fa-r8zg.38 (an entry names the document it posts)",
                fix,
            )
        }
    };
    let (kind, legal_entity, party) = match identity {
        DocumentIdentity::Undeclared => return Ok(()),
        DocumentIdentity::RuleDerivation { event, .. } => {
            return match &proposal.origin {
                EntryOrigin::Rule { event_ref, .. } if event_ref == event => Ok(()),
                _ if replacement => Ok(()),
                _ => Err(refused(
                    format!(
                        "the entry names {}, which it does not derive",
                        identity.label()
                    ),
                    "derive the entry with fa rule derive",
                )),
            };
        }
        DocumentIdentity::Numbered {
            kind,
            legal_entity,
            party,
            ..
        }
        | DocumentIdentity::Unnumbered {
            kind,
            legal_entity,
            party,
            ..
        } => (kind, legal_entity, party),
    };
    if proposal.class == EntryClass::PENDING {
        return Err(refused(
            format!(
                "a pending entry reserves; it does not enter {}",
                identity.label()
            ),
            "name the document on the entry that posts",
        ));
    }
    if proposal.class == EntryClass::MIGRATION {
        return Err(refused(
            format!(
                "a migrated entry does not enter {}: if its run were abandoned, the number would stay taken",
                identity.label()
            ),
            "leave the document out of the migrated entry, and give its number in the description",
        ));
    }
    if !leg_entities.contains(legal_entity) {
        let posts_for: BTreeSet<&str> = leg_entities
            .iter()
            .map(|entity| entity.as_deref().unwrap_or("no legal entity"))
            .collect();
        return Err(refused(
            format!(
                "{} belongs to {}, but the legs post for {}",
                identity.label(),
                legal_entity.as_deref().unwrap_or("no legal entity"),
                posts_for.into_iter().collect::<Vec<_>>().join(", ")
            ),
            "name the legal entity the document's legs post for",
        ));
    }
    let on_a_leg = match party {
        Some(party) => proposal.legs.iter().any(|leg| {
            leg.dimension_set
                .contains(&(fa_model::PARTY_DIMENSION, *party))
        }),
        None => !kind.party_counts(),
    };
    if !on_a_leg {
        return Err(refused(
            format!(
                "{} names {}",
                identity.label(),
                if party.is_some() {
                    "a party that is on none of the legs"
                } else {
                    "no party, and its number is the party's own"
                }
            ),
            "give the document the party on its receivable or payable leg: \"document\": {…, \"party\": \"<party code>\"}",
        ));
    }
    let owners = owners(proposal, leg_entities);
    let together = |(entity, on): &(Option<String>, Option<VId>)| {
        entity == legal_entity && (party.is_none() || on == party)
    };
    if !owners.iter().any(together) {
        let posts_for: BTreeSet<&str> = owners
            .iter()
            .filter(|(_, on)| party.is_none() || on == party)
            .map(|(entity, _)| entity.as_deref().unwrap_or("no legal entity"))
            .collect();
        return Err(refused(
            format!(
                "{} belongs to {}, but the legs of its party post for {}",
                identity.label(),
                legal_entity.as_deref().unwrap_or("no legal entity"),
                posts_for.into_iter().collect::<Vec<_>>().join(", ")
            ),
            "name the legal entity that the party's own leg posts for",
        ));
    }
    Ok(())
}

/// Whose document an entry may be: the legal entity and the party of each leg
/// that names a party, or of every leg when none does.
fn owners(
    proposal: &EntryPayload,
    leg_entities: &[Option<String>],
) -> BTreeSet<(Option<String>, Option<VId>)> {
    let all: BTreeSet<_> = proposal
        .legs
        .iter()
        .zip(leg_entities)
        .map(|(leg, entity)| {
            let party = leg
                .dimension_set
                .iter()
                .find(|(dimension, _)| *dimension == fa_model::PARTY_DIMENSION)
                .map(|(_, party)| *party);
            (entity.clone(), party)
        })
        .collect();
    if all.iter().any(|(_, party)| party.is_some()) {
        all.into_iter()
            .filter(|(_, party)| party.is_some())
            .collect()
    } else {
        all
    }
}

/// The live entry that holds this number for another owner the legs name, if
/// any. A bill whose legs post for two legal entities, or to two parties, is
/// one bill: without this, two people who each name another of them would
/// enter it twice. An owner that shares neither the entity nor the party is
/// the other side of an intercompany entry, with numbers of its own.
fn held_for_another_owner<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    identity: &DocumentIdentity,
    proposal: &EntryPayload,
    leg_entities: &[Option<String>],
) -> Result<Option<EntryRef>, KernelError> {
    let DocumentIdentity::Numbered {
        kind,
        legal_entity,
        party,
        raw_number,
    } = identity
    else {
        return Ok(None);
    };
    let owners = owners(proposal, leg_entities);
    let parties: BTreeSet<Option<VId>> = owners
        .iter()
        .filter(|(entity, on)| entity == legal_entity && (party.is_none() || on == party))
        .map(|(_, on)| *on)
        .collect();
    for (entity, on) in owners {
        if entity != *legal_entity && !parties.contains(&on) {
            continue;
        }
        let other = DocumentIdentity::Numbered {
            kind: *kind,
            legal_entity: entity,
            party: on,
            raw_number: raw_number.clone(),
        };
        if other.same_claim(identity, book.book_id) {
            continue;
        }
        let (Some(digest), Some(vid)) = (
            other.identity_digest(book.book_id),
            other.claim_vertex_vid(book.book_id),
        ) else {
            continue;
        };
        let stored = txn.vertex_scalar(db, vid, property::FA_PAYLOAD)?;
        let state = decode_claim_scalar(stored.as_ref(), book.book_id, digest)?;
        if let Some(holder) = state.places.iter().find_map(|place| place.live_entry) {
            return Ok(Some(holder));
        }
    }
    Ok(None)
}

/// Who entered `entry`, when and for how much, and whether that is what
/// `proposal` enters: what tells a colleague's entry from a second document.
fn describe<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    entry: EntryRef,
    proposal: &EntryPayload,
) -> Result<String, KernelError> {
    let missing = || KernelError::Corrupt(format!("document entry {:032x} is gone", entry.vid.0));
    let row = txn.vertex(db, entry.vid)?.ok_or_else(missing)?;
    let recorded = crate::entry_storage::decode_staged(txn, db, &row)?.proposal;
    let who = crate::principal::current_principal_in(txn, db, book, recorded.principal_ref)?
        .map_or_else(
            || format!("principal {:032x}", recorded.principal_ref.0),
            |registered| registered.record.display_name,
        );
    let amounts = |payload: &EntryPayload| {
        payload
            .unit_totals
            .iter()
            .map(|total| Amount::new(UnitId(total.unit_id), total.debits).render(&book.units))
            .collect::<Vec<_>>()
            .join(" and ")
    };
    let (held, offered) = (amounts(&recorded), amounts(proposal));
    // Its own reversal leaves the document entered, and nobody can reverse or
    // replace it then: what remains is an entry beside it.
    let accrual = recorded
        .extensions
        .iter()
        .any(|(tag, _)| *tag == fa_model::entry::AUTO_REVERSE_EXTENSION);
    Ok(format!(
        "entry {:032x}, by {who} at sequence {}, effective {}, for {held}{}{}",
        entry.vid.0,
        row.created_at.0,
        recorded.effective_date.render(),
        if held == offered {
            ", the same amount as this one".to_string()
        } else {
            format!("; this one is for {offered}")
        },
        if accrual {
            "; it is an accrual that reverses itself, so what follows it is entered with --in-addition-to"
        } else {
            ""
        }
    ))
}

/// The document `proposal` itself names, if any. An extension that only
/// stores why a duplicate was allowed names none.
fn names_document(proposal: &EntryPayload) -> Result<Option<DocumentClaimExtension>, KernelError> {
    Ok(proposal
        .document_claim()?
        .filter(|named| named.identity != DocumentIdentity::Undeclared))
}

/// Whether a correction names exactly the document `identity` and the place
/// it takes under it. One that takes a place out of the books names neither.
fn names_its_place(
    named: &DocumentClaimExtension,
    op: &EffectiveOp,
    identity: &DocumentIdentity,
    book: Id128,
) -> bool {
    let action = match *op {
        EffectiveOp::Replace { target } => DocumentPlaceAction::KeepPlace { replaced: target },
        EffectiveOp::UndoReversal { reversal } => DocumentPlaceAction::UndoReversal { reversal },
        _ => return false,
    };
    named.action == action && named.identity.same_claim(identity, book)
}

/// The entry that `target` took out of the books, when `target` is the
/// reversal half of a replacement. The replacement keeps that entry's place,
/// so this half has none of its own, and reversing it alone would put a second
/// entry beside the replacement. The law then answers for the replaced entry:
/// it names the one that is live now.
fn replaced_in_pair<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    state: &DocumentClaimState,
    target: EntryRef,
) -> Result<Option<EntryRef>, KernelError> {
    let held = |entry: EntryRef| {
        state
            .places
            .iter()
            .any(|place| place.history.contains(&entry))
    };
    if held(target) {
        return Ok(None);
    }
    let Some(row) = txn.vertex(db, target.vid)? else {
        return Ok(None);
    };
    let entry = crate::entry_storage::decode_staged(txn, db, &row)?;
    Ok(entry
        .proposal
        .supersession
        .iter()
        .find(|link| link.kind == SupersessionKind::Reverses)
        .map(|link| link.target)
        .filter(|replaced| held(*replaced)))
}

fn reversal_names_document() -> Refusal {
    claim_refusal(
        "a reversal enters no document: only one that undoes a reversal names one, the document it puts back",
        "leave the document out of the reversal; it is that of the entry it reverses",
    )
}

/// A reversal that moves no place of a document, because its target has none
/// or its replacement keeps the place, names no document either.
pub(crate) fn validate_unclaimed_reversal(proposal: &EntryPayload) -> Outcome<()> {
    Ok(
        if proposal.class == EntryClass::REVERSAL && names_document(proposal)?.is_some() {
            Err(reversal_names_document())
        } else {
            Ok(())
        },
    )
}

/// Validate a document-claim transition inside `txn`, witnessing `claim_vid`
/// so concurrent transactions claiming the same identity conflict via FCW.
///
/// Doctrine 8 (authorization precedes observation): `may_read` decides, from
/// the caller's capability, whether a refusal may describe the entry it met.
/// It is asked before that entry is loaded.
pub(crate) fn validate_post<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    proposal: &EntryPayload,
    leg_entities: &[Option<String>],
    may_read: &dyn Fn(VId) -> Result<bool, KernelError>,
) -> Outcome<()> {
    if let Some(ext) = proposal.document_claim()? {
        if !matches!(ext.reasons_say_something(&book.seal_key), Ok(true)) {
            return Ok(Err(Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                "the reason this entry gives is empty, or not sealed under this book's key",
                "plan §8.5 (free text of an entry is sealed); fa-r8zg.38",
                "say in words why the document has no number, or why the possible duplicate is meant",
            )));
        }
        if proposal.class != EntryClass::REVERSAL
            && let Err(refusal) = names_what_it_posts(&ext.identity, proposal, leg_entities)
        {
            return Ok(Err(refusal));
        }
    }
    let Some((identity, resolved_op)) = (match resolve_effective_in_txn(txn, db, book, proposal)? {
        Ok(v) => v,
        Err(r) => return Ok(Err(r)),
    }) else {
        return validate_unclaimed_reversal(proposal);
    };
    // A replacement that names no document keeps the replaced entry's, which
    // must then still be what its own legs post. A party that is no part of
    // the number may be the very thing it corrects.
    if proposal.class == EntryClass::REPLACEMENT {
        let mut kept = identity.clone();
        if let DocumentIdentity::Numbered { kind, party, .. } = &mut kept
            && !kind.party_counts()
        {
            *party = None;
        }
        if let Err(refusal) = names_what_it_posts(&kept, proposal, leg_entities) {
            return Ok(Err(refusal));
        }
    }
    let Some(id_digest) = identity.identity_digest(book.book_id) else {
        return Ok(Err(claim_refusal(
            "the document has an empty number",
            "give the document's number, or say why it has none with --no-number <reason>",
        )));
    };
    let Some(claim_vid) = identity.claim_vertex_vid(book.book_id) else {
        return Ok(Ok(()));
    };
    let old = txn.vertex_scalar(db, claim_vid, property::FA_PAYLOAD)?;
    let committed = db.vertex_at(claim_vid, txn.basis())?.and_then(|row| {
        row.props
            .iter()
            .find(|(k, _)| *k == property::FA_PAYLOAD)
            .map(|(_, v)| crate::rows::stored_scalar(v).clone())
    });
    if old != committed {
        return Ok(Err(claim_refusal(
            format!(
                "another entry of this batch already enters or corrects {}",
                identity.label()
            ),
            "post that entry first, then the one that follows, reverses or replaces it; in a draft, promote that entry first",
        )));
    }
    let state = decode_claim_scalar(old.as_ref(), book.book_id, id_digest)?;
    let mut op = finalize_op(&state, resolved_op);
    if let EffectiveOp::Reverse { target } = op
        && let Some(replaced) = replaced_in_pair(txn, db, &state, target)?
    {
        op = EffectiveOp::Reverse { target: replaced };
    } else if proposal.class == EntryClass::REVERSAL
        && let Some(named) = names_document(proposal)?
        && !names_its_place(&named, &op, &identity, book.book_id)
    {
        return Ok(Err(reversal_names_document()));
    }
    let verdict = check_transition(&state, &op);
    // An empty place is no invitation while the document is live for another
    // of its owners.
    let elsewhere = if matches!(op, EffectiveOp::Reverse { .. })
        || !matches!(verdict, Ok(()) | Err(Blocked::Emptied { .. }))
    {
        None
    } else {
        held_for_another_owner(txn, db, book, &identity, proposal, leg_entities)?
    };
    let blocked = match (elsewhere, verdict) {
        (Some(holder), _) => Blocked::Elsewhere { holder },
        (None, Err(blocked)) => blocked,
        (None, Ok(())) => return Ok(Ok(())),
    };
    let found = match blocked.found() {
        Some(entry) if may_read(entry.vid)? => Some(describe(txn, db, book, entry, proposal)?),
        _ => None,
    };
    Ok(Err(blocked.refusal(&identity.label(), found.as_deref())))
}

/// Stage the atomic create or CAS update of the document-claim vertex inside
/// the entry's posting batch (`has_leg`). True when it updates a claim that is
/// already stored: such a post is not append-only, and the engine refuses it
/// on the append-only commit path.
pub(crate) fn stage_post<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    entry: &Entry,
    evid: VId,
    batch: &mut WriteBatch,
    tracker: &mut crate::batch::TemplateByteTracker,
) -> Result<bool, KernelError> {
    let Some((identity, resolved_op)) =
        (match resolve_effective_in_txn(txn, db, book, &entry.proposal)? {
            Ok(v) => v,
            Err(r) => return Err(KernelError::Corrupt(r.message)),
        })
    else {
        return Ok(false);
    };
    let id_digest = identity
        .identity_digest(book.book_id)
        .ok_or_else(|| KernelError::Corrupt("missing document identity digest".into()))?;
    let claim_vid = identity
        .claim_vertex_vid(book.book_id)
        .ok_or_else(|| KernelError::Corrupt("missing document claim vid".into()))?;
    let old = txn.vertex_scalar(db, claim_vid, property::FA_PAYLOAD)?;
    let mut state = decode_claim_scalar(old.as_ref(), book.book_id, id_digest)?;
    let op = finalize_op(&state, resolved_op);
    apply_transition(&mut state, &op, entry.entry_ref(evid))?;
    let next = scalar_bytes("document claim", state.canonical_bytes()?)?;
    let updates = old.is_some();
    if updates {
        tracker.set_vertex_property(
            relation::HAS_LEG,
            claim_vid,
            property::FA_PAYLOAD,
            old.clone(),
            Some(next.clone()),
        );
        batch.compare_and_set_vertex_property(
            claim_vid,
            property::FA_PAYLOAD,
            old,
            next,
            WriteMismatchPolicy::AbortWrite,
        );
    } else {
        let props = vec![(property::FA_PAYLOAD, next)];
        tracker.create_vertex(relation::HAS_LEG, claim_vid, 1, &props);
        batch.create_vertex(claim_vid, vec![label::INTENT_OUTCOME], props);
    }
    Ok(updates)
}

/// The entries that stand for `identity` in this transaction's view. The read
/// is a witness: an entry that takes a place meanwhile aborts the transaction.
pub(crate) fn live_entries_in_txn<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    identity: &DocumentIdentity,
) -> Result<Vec<EntryRef>, KernelError> {
    let (Some(digest), Some(vid)) = (
        identity.identity_digest(book.book_id),
        identity.claim_vertex_vid(book.book_id),
    ) else {
        return Ok(Vec::new());
    };
    let row = txn.vertex(db, vid)?;
    let payload = row.as_ref().and_then(|row| {
        row.props
            .iter()
            .find(|(key, _)| *key == property::FA_PAYLOAD)
            .map(|(_, value)| crate::rows::stored_scalar(value))
    });
    Ok(decode_claim_scalar(payload, book.book_id, digest)?.live_entries())
}

/// Read the current stored [`DocumentClaimState`] for `identity` at `at`.
pub fn read_claim_state<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    identity: &DocumentIdentity,
    at: CommitSeq,
) -> Result<Option<DocumentClaimState>, KernelError> {
    let Some(id_digest) = identity.identity_digest(book.book_id) else {
        return Ok(None);
    };
    let Some(claim_vid) = identity.claim_vertex_vid(book.book_id) else {
        return Ok(None);
    };
    let Some(row) = db.vertex_at(claim_vid, at)? else {
        return Ok(None);
    };
    let payload = row
        .props
        .iter()
        .find(|(k, _)| *k == property::FA_PAYLOAD)
        .map(|(_, v)| crate::rows::stored_scalar(v));
    let state = decode_claim_scalar(payload, book.book_id, id_digest)?;
    Ok(Some(state))
}

/// What holds the place a document's entry once took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocumentStanding {
    /// This entry, which is live.
    Live(EntryRef),
    /// Nothing, since this reversal.
    Emptied(EntryRef),
}

/// What became of the document that entry `vid` entered, as of `at`; `None`
/// when the entry took no place.
pub fn document_standing<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    vid: VId,
    at: CommitSeq,
) -> Result<Option<DocumentStanding>, KernelError> {
    Ok(place_at(db, book, vid, at)?.and_then(|place| {
        place
            .live_entry
            .map(DocumentStanding::Live)
            .or(place.emptied_by.map(DocumentStanding::Emptied))
    }))
}

/// The place that entry `vid` ever took under its document, as of `at`.
fn place_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    vid: VId,
    at: CommitSeq,
) -> Result<Option<StoredPlace>, KernelError> {
    let identity = ancestor_identity(vid, |vid| {
        Ok(crate::post::read_entry_at(db, vid, at)?.map(|(entry, _)| entry))
    })?;
    let Some(identity) = identity else {
        return Ok(None);
    };
    let state = read_claim_state(db, book, &identity, at)?;
    Ok(state.and_then(|state| {
        let index = state.place_of_entry(vid)?;
        state.places.into_iter().nth(index)
    }))
}

/// The entry that opened the place `vid` ever took, as of `at`; `None` when it
/// took none. It never changes, whoever corrects the place later, so a key
/// made from it finds the same request again.
pub fn place_start<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    vid: VId,
    at: CommitSeq,
) -> Result<Option<VId>, KernelError> {
    Ok(place_at(db, book, vid, at)?.map(|place| place.first_entry.vid))
}

/// Whether `vid` is recorded and stands as of `at`. An entry has at most one
/// reversal, at an identity derived from it, and a reversal that is itself
/// reversed takes nothing back.
pub fn stands_at<V: Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
    at: CommitSeq,
) -> Result<bool, KernelError> {
    let mut stands = false;
    let mut current = vid;
    while db
        .vertex_at(current, at)?
        .is_some_and(|row| row.labels.contains(&label::ENTRY))
    {
        stands = !stands;
        current = crate::rows::reversal_vid(current);
    }
    Ok(stands)
}

/// Every entry that ever held the place `reversal` emptied, oldest first, as
/// of `at`; empty when it emptied none.
pub fn document_holders<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    reversal: VId,
    at: CommitSeq,
) -> Result<Vec<EntryRef>, KernelError> {
    let identity = ancestor_identity(reversal, |vid| {
        Ok(crate::post::read_entry_at(db, vid, at)?.map(|(entry, _)| entry))
    })?;
    let Some(identity) = identity else {
        return Ok(Vec::new());
    };
    let Some(state) = read_claim_state(db, book, &identity, at)? else {
        return Ok(Vec::new());
    };
    let place = state
        .reversals
        .iter()
        .find(|emptied| emptied.reversal.vid == reversal)
        .and_then(|emptied| usize::try_from(emptied.place_idx).ok())
        .and_then(|idx| state.places.get(idx));
    Ok(place.map_or_else(Vec::new, |place| place.history.clone()))
}

/// Summary produced by [`verify_document_claims`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentClaimVerification {
    pub claims_verified: usize,
    pub total_places: usize,
    pub total_live_entries: usize,
}

/// Refold every document claim from the immutable journal up to `at` and prove
/// every stored claim vertex matches the refold bit-for-bit (FA-INV-04).
pub fn verify_document_claims<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    at: CommitSeq,
) -> Result<DocumentClaimVerification, KernelError> {
    let rows = crate::op_witness::vertices_at(db, at)?;
    let mut entries = Vec::new();
    let mut stored_claims: BTreeMap<VId, Vec<u8>> = BTreeMap::new();
    for row in &rows {
        if row.labels.contains(&label::ENTRY) {
            if let Some((entry, recorded)) = crate::post::read_entry_at(db, row.vid, at)? {
                entries.push((recorded, row.vid, entry));
            }
        } else if row.labels.as_slice() == [label::INTENT_OUTCOME]
            && let Some((_, val)) = row.props.iter().find(|(k, _)| *k == property::FA_PAYLOAD)
            && let CanonicalScalar::Bytes(b) = crate::rows::stored_scalar(val)
            && b.as_slice().starts_with(DOC_CLAIM_MAGIC)
        {
            stored_claims.insert(row.vid, b.as_slice().to_vec());
        }
    }
    entries.sort_by_key(|(seq, vid, _)| (*seq, *vid));

    // A paired Reversal co-committed at the exact same CommitSeq as a
    // Replacement of the same target is part of an atomic replacement pair;
    // the Replacement keeps the place directly without emptying it.
    let paired_replace_targets: BTreeSet<(CommitSeq, VId)> = entries
        .iter()
        .filter(|(_, _, e)| e.proposal.class == EntryClass::REPLACEMENT)
        .filter_map(|(seq, _, e)| {
            e.proposal
                .supersession
                .iter()
                .find(|s| s.kind == SupersessionKind::Replaces)
                .map(|s| (*seq, s.target.vid))
        })
        .collect();

    let mut identity_of: BTreeMap<VId, DocumentIdentity> = BTreeMap::new();
    let mut states: BTreeMap<VId, DocumentClaimState> = BTreeMap::new();
    let mut last_seq_by_claim: BTreeMap<VId, CommitSeq> = BTreeMap::new();

    for (recorded, vid, entry) in entries {
        cx.query()
            .checkpoint()
            .map_err(WriteTxnError::Interrupted)?;
        let ext = entry.proposal.document_claim()?;
        // What a correction says of its document is what it does to it.
        let named = match entry.proposal.class {
            EntryClass::REVERSAL => names_document(&entry.proposal)?,
            EntryClass::REPLACEMENT => {
                names_document(&entry.proposal)?.filter(|named| named.identity.has_claim_place())
            }
            _ => None,
        };
        let misnamed = || {
            KernelError::Corrupt(format!(
                "correction {:032x} names a document or a place that is not its own",
                vid.0
            ))
        };
        let resolved: Option<(DocumentIdentity, ResolvedOp)> =
            if entry.proposal.class == EntryClass::REPLACEMENT {
                entry
                    .proposal
                    .supersession
                    .iter()
                    .find(|s| s.kind == SupersessionKind::Replaces)
                    .and_then(|s| {
                        identity_of.get(&s.target.vid).cloned().map(|id| {
                            (
                                id,
                                ResolvedOp::Known(EffectiveOp::Replace { target: s.target }),
                            )
                        })
                    })
            } else if entry.proposal.class == EntryClass::REVERSAL {
                entry
                    .proposal
                    .supersession
                    .iter()
                    .find(|s| s.kind == SupersessionKind::Reverses)
                    .filter(|_| !is_scheduled_reversal(&entry.proposal))
                    .and_then(|s| {
                        if paired_replace_targets.contains(&(recorded, s.target.vid)) {
                            return None;
                        }
                        let id = identity_of.get(&s.target.vid)?.clone();
                        Some((id, ResolvedOp::ReversalOf { target: s.target }))
                    })
            } else if let Some(ext) = ext
                && ext.identity.has_claim_place()
            {
                let op = match ext.action {
                    DocumentPlaceAction::Plain => EffectiveOp::Plain,
                    DocumentPlaceAction::InAdditionTo { target } => {
                        EffectiveOp::InAdditionTo { target }
                    }
                    DocumentPlaceAction::AfterReversal { reversal } => {
                        EffectiveOp::AfterReversal { reversal }
                    }
                    DocumentPlaceAction::KeepPlace { .. }
                    | DocumentPlaceAction::UndoReversal { .. } => {
                        return Err(KernelError::Corrupt(
                            "unexpected place action on non-correction entry".into(),
                        ));
                    }
                };
                Some((ext.identity, ResolvedOp::Known(op)))
            } else {
                None
            };

        if let Some((id, resolved_op)) = resolved {
            let id_digest = id
                .identity_digest(book.book_id)
                .ok_or_else(|| KernelError::Corrupt("empty identity digest in journal".into()))?;
            let claim_vid = id
                .claim_vertex_vid(book.book_id)
                .ok_or_else(|| KernelError::Corrupt("missing claim vid in journal".into()))?;
            if last_seq_by_claim.insert(claim_vid, recorded) == Some(recorded) {
                return Err(KernelError::Corrupt(format!(
                    "multiple journal entries modified document claim {:032x} at the same commit sequence {}",
                    claim_vid.0, recorded.0
                )));
            }
            let state = states
                .entry(claim_vid)
                .or_insert_with(|| DocumentClaimState::empty(book.book_id, id_digest));
            let op = finalize_op(state, resolved_op);
            if named.is_some_and(|named| !names_its_place(&named, &op, &id, book.book_id)) {
                return Err(misnamed());
            }
            apply_transition(state, &op, entry.entry_ref(vid))?;
            identity_of.insert(vid, id);
        } else if named.is_some() {
            return Err(misnamed());
        }
    }

    if stored_claims.len() != states.len() {
        return Err(KernelError::Corrupt(format!(
            "document claim vertex count ({}) differs from journal refold ({})",
            stored_claims.len(),
            states.len()
        )));
    }
    let mut total_places = 0usize;
    let mut total_live_entries = 0usize;
    for (claim_vid, expected_state) in &states {
        let expected_bytes = expected_state.canonical_bytes()?;
        let Some(actual_bytes) = stored_claims.get(claim_vid) else {
            return Err(KernelError::Corrupt(format!(
                "missing stored document claim vertex {:032x}",
                claim_vid.0
            )));
        };
        if actual_bytes != &expected_bytes {
            return Err(KernelError::Corrupt(format!(
                "stored document claim vertex {:032x} drifted from journal refold",
                claim_vid.0
            )));
        }
        total_places += expected_state.places.len();
        total_live_entries += expected_state.live_entries().len();
    }
    Ok(DocumentClaimVerification {
        claims_verified: states.len(),
        total_places,
        total_live_entries,
    })
}
