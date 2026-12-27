//! Immutable correction lineage and metadata-only bank decision history.
//!
//! The active claims are a fold of native confirmation and Unmatch births.
//! Every former row and edge remains immutable. Metadata history authenticates
//! those recorded decisions without fetching original BankStatement/manifest
//! bytes; the existing full-source reader continues to verify that separate
//! evidence scope.

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_model::symbols::{label, property, relation};
use fa_model::{Id128, Oid, Reader, Writer, domain_digest};
use fa_policy::{Capability, Observes, Op, Profile, Reach};
use fgdb::{Database, VertexRow, WriteBatch, WriteTxn, WriteTxnError};
use fgdb_delta_types::{DeltaRow, ElementId, LabelId, PropertyKeyId};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use super::{
    BankDecisionRef, BankLegPart, BankMatchConfirmation, BankMatchRecorded, checkpoint, conflict,
    drift, invalid, short_id, verify,
};
use crate::genesis::BookContext;
use crate::refusal::{KernelError, Outcome, Refusal, exit};
use crate::rows::{book_root, edge_id, same_props, scalar_bytes, scalar_text};

pub const UNMATCH_SCHEMA_REGISTRY: &str =
    include_str!("../../../../registries/object_schemas/bank_unmatch.toml");

const UNMATCH_MAGIC: &[u8; 15] = b"FA-BANK-UNMATCH";
const UNMATCH_DOMAIN: &[u8] = b"fa:bank-unmatch-record:v1";
const UNMATCH_METHOD: &str = "explicit-unmatch";
pub const MAX_BANK_REASON_BYTES: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankUnmatchRequest {
    pub target: BankDecisionRef,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankUnmatch {
    pub book_id: Id128,
    pub target: BankDecisionRef,
    pub unmatched_by: VId,
    pub unmatching_profile: Profile,
    pub capability_commitment: [u8; 32],
    pub security_policy_epoch: u64,
    /// None encodes the exact published v1.0 value, which had no reason.
    /// Every new release states one (v1.1).
    pub reason: Option<String>,
}

/// A reason a reader can use: not blank, and small enough to record.
pub(super) fn is_reason(text: &str) -> bool {
    !text.trim().is_empty() && text.len() <= MAX_BANK_REASON_BYTES
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankUnmatchRecorded {
    pub unmatch_vid: VId,
    pub unmatch_digest: [u8; 32],
    pub recorded_at: CommitSeq,
    pub already_recorded: bool,
    pub unmatch: BankUnmatch,
}

/// Immutable native decision facts, their explicit corrections, and the active
/// subset at one prefix. This is not a statement-balance reconciliation, a
/// complete outstanding-item inventory, or a reconciled-through lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankMatchHistory {
    pub known_at: CommitSeq,
    pub confirmations: Vec<BankMatchRecorded>,
    pub unmatches: Vec<BankUnmatchRecorded>,
    pub active: Vec<BankMatchRecorded>,
}

fn corrupt(error: impl core::fmt::Display) -> KernelError {
    KernelError::Corrupt(format!("bank correction: {error}"))
}

impl BankUnmatch {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::new();
        w.fixed(UNMATCH_MAGIC)
            .u16(1)
            .u16(u16::from(self.reason.is_some()))
            .fixed(&self.book_id.0)
            .u128(self.target.vid.0)
            .fixed(&self.target.digest)
            .u128(self.unmatched_by.0)
            .u8(self.unmatching_profile.tag())
            .fixed(&self.capability_commitment)
            .u64(self.security_policy_epoch);
        if let Some(reason) = &self.reason {
            w.str(reason);
        }
        w.finish().map_err(corrupt)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(bytes);
        let magic = r.fixed::<15>("bank_unmatch.magic").map_err(corrupt)?;
        let major = r.u16("bank_unmatch.major").map_err(corrupt)?;
        let minor = r.u16("bank_unmatch.minor").map_err(corrupt)?;
        if magic != *UNMATCH_MAGIC || major != 1 || minor > 1 {
            return Err(corrupt("unknown Unmatch record version"));
        }
        let result = Self {
            book_id: Id128(r.fixed("bank_unmatch.book").map_err(corrupt)?),
            target: BankDecisionRef {
                vid: VId(r.u128("bank_unmatch.target").map_err(corrupt)?),
                digest: r.fixed("bank_unmatch.target_digest").map_err(corrupt)?,
            },
            unmatched_by: VId(r.u128("bank_unmatch.principal").map_err(corrupt)?),
            unmatching_profile: Profile::from_tag(r.u8("bank_unmatch.profile").map_err(corrupt)?)
                .ok_or_else(|| corrupt("unknown Unmatch principal profile"))?,
            capability_commitment: r.fixed("bank_unmatch.capability").map_err(corrupt)?,
            security_policy_epoch: r.u64("bank_unmatch.policy_epoch").map_err(corrupt)?,
            reason: if minor == 0 {
                None
            } else {
                let reason = r
                    .str(MAX_BANK_REASON_BYTES, "bank_unmatch.reason")
                    .map_err(corrupt)?;
                Some(reason.to_string())
            },
        };
        r.finish().map_err(corrupt)?;
        if result.unmatching_profile != Profile::Human || result.canonical_bytes()? != bytes {
            return Err(corrupt("Unmatch lacks a canonical Human attribution"));
        }
        if result
            .reason
            .as_deref()
            .is_some_and(|reason| !is_reason(reason))
        {
            return Err(corrupt("Unmatch states a blank reason"));
        }
        Ok(result)
    }

    pub fn digest(&self) -> Result<[u8; 32], KernelError> {
        Ok(domain_digest(UNMATCH_DOMAIN, &[&self.canonical_bytes()?]))
    }

    #[must_use]
    pub fn vid(&self) -> VId {
        unmatch_vid(self.book_id, self.target)
    }

    fn recorded(
        &self,
        at: CommitSeq,
        already_recorded: bool,
    ) -> Result<BankUnmatchRecorded, KernelError> {
        Ok(BankUnmatchRecorded {
            unmatch_vid: self.vid(),
            unmatch_digest: self.digest()?,
            recorded_at: at,
            already_recorded,
            unmatch: self.clone(),
        })
    }
}

fn unmatch_vid(book: Id128, target: BankDecisionRef) -> VId {
    short_id(domain_digest(
        b"fa:vid:bank-unmatch:v1",
        &[&book.0, &target.vid.0.to_le_bytes(), &target.digest],
    ))
}

fn unmatch_props(
    value: &BankUnmatch,
) -> Result<Vec<(PropertyKeyId, CanonicalScalar)>, KernelError> {
    let mut props = vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes("bank_unmatch.payload", value.canonical_bytes()?)?,
        ),
        (
            property::FA_DIGEST,
            scalar_bytes("bank_unmatch.digest", value.digest()?.to_vec())?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("bank_unmatch.book", value.book_id.0.to_vec())?,
        ),
        (
            property::CODE,
            scalar_text("bank_unmatch.method", UNMATCH_METHOD)?,
        ),
    ];
    props.sort_by_key(|(key, _)| key.0);
    Ok(props)
}

fn read_unmatch(row: &VertexRow, book: Id128) -> Outcome<BankUnmatchRecorded> {
    let value = match BankUnmatch::decode(verify::payload(row)?) {
        Ok(value) => value,
        Err(error) => return Ok(Err(drift(error.to_string()))),
    };
    if row.labels.as_slice() != [label::BANK_UNMATCH]
        || value.book_id != book
        || value.vid() != row.vid
        || !same_props(&row.props, &unmatch_props(&value)?)
    {
        return Ok(Err(drift(
            "the Unmatch identity, book or canonical mirrors disagree",
        )));
    }
    Ok(Ok(value.recorded(row.created_at, false)?))
}

/// Admit a metadata history prefix without hydrating or observing that history.
/// CLI and facade opening paths use this before stamping read metadata.
pub fn admit_bank_match_history<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Outcome<CommitSeq> {
    if let Err(denial) = fa_policy::admit_read(capability, capability.holder(), book.book_id)
        .and_then(|()| {
            fa_policy::require(capability, Op::Reconcile, "reading bank decision history")
        })
    {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    // A historical prefix never restores revoked or expired current authority.
    if let Err(refusal) = crate::policy::current_at(db, book, capability)? {
        return Ok(Err(refusal));
    }
    let mut reach = Reach::whole_book(true);
    reach.observes = known_at.map_or(Observes::Head, Observes::At);
    if let Err(denial) = fa_policy::reach(capability, &reach, None) {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    let frontier = db.frontier()?;
    let selected = known_at.unwrap_or(frontier);
    if selected > frontier {
        return Ok(Err(invalid(
            "bank decision history cannot select a future native prefix",
        )));
    }
    Ok(Ok(selected))
}

/// Metadata-only authenticated history. Current Read and Reconcile admission
/// precedes hydration or observation. External manifests need no fetching.
/// The optional statement OID filters output after the complete claim fold.
pub async fn bank_match_history<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    known_at: Option<CommitSeq>,
    statement_oid: Option<Oid>,
) -> Outcome<BankMatchHistory> {
    if let Err(refusal) = admit_bank_match_history(db, book, capability, known_at)? {
        return Ok(Err(refusal));
    }
    checkpoint(cx)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, cx).await? {
        return Ok(Err(refusal));
    }
    let at = match admit_bank_match_history(db, book, capability, known_at)? {
        Ok(at) => at,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut result = match history_at(db, cx, book, at)? {
        Ok(result) => result,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if let Some(statement) = statement_oid {
        result
            .confirmations
            .retain(|recorded| recorded.confirmation.statement_oid == statement);
        let kept: BTreeSet<_> = result
            .confirmations
            .iter()
            .map(|recorded| recorded.match_vid)
            .collect();
        result
            .unmatches
            .retain(|recorded| kept.contains(&recorded.unmatch.target.vid));
        result
            .active
            .retain(|recorded| recorded.confirmation.statement_oid == statement);
    }
    Ok(Ok(result))
}

/// Native history is the authority, including births hidden by deletion or
/// relabeling. A rewrite followed by exact restoration remains a rewrite.
/// The same law is used by metadata history, publication and exact retries.
fn births<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    at: CommitSeq,
) -> Outcome<BTreeMap<VId, (LabelId, CommitSeq)>> {
    let families = [
        label::BANK_MATCH,
        label::BANK_MATCHED_LEG,
        label::BANK_UNMATCH,
    ];
    let mut births = BTreeMap::new();
    let mut through = 0_u64;
    for batch in db.delta_since(CommitSeq(0))? {
        let seq = batch.commit_seq();
        if seq > at {
            break;
        }
        checkpoint(cx)?;
        if through.checked_add(1) != Some(seq.0) {
            return Ok(Err(drift(
                "bank decision integrity requires complete native history from sequence zero",
            )));
        }
        // Coordinates sort canonically, not causally; discover all births first.
        for coordinate in batch.coordinate_entries() {
            for row in &coordinate.rows {
                checkpoint(cx)?;
                if let DeltaRow::CreateVertex { vid, labels, .. } = row
                    && let Some(kind) = labels.iter().find(|kind| families.contains(kind))
                    && (labels.as_slice() != [*kind] || births.insert(*vid, (*kind, seq)).is_some())
                {
                    return Ok(Err(drift(
                        "a bank decision or claim has an invalid or repeated native birth",
                    )));
                }
            }
        }
        for coordinate in batch.coordinate_entries() {
            for row in &coordinate.rows {
                checkpoint(cx)?;
                if let DeltaRow::LabelMembership {
                    vid,
                    label: changed,
                    after: true,
                    ..
                } = row
                    && families.contains(changed)
                    && births.get(vid).is_none_or(|(kind, _)| kind != changed)
                {
                    return Ok(Err(drift(
                        "a later label cannot manufacture bank decision or claim history",
                    )));
                }
                let touched = match row {
                    DeltaRow::Property {
                        elem: ElementId::Vertex(vid),
                        ..
                    }
                    | DeltaRow::LabelMembership { vid, .. }
                    | DeltaRow::DeleteVertex { vid, .. } => Some(vid),
                    _ => None,
                };
                if let Some(vid) = touched
                    && births.get(vid).is_some_and(|(_, born)| *born < seq)
                {
                    return Ok(Err(drift(format!(
                        "bank decision or claim {:032x} was modified at {}; restoration cannot erase that mutation",
                        vid.0, seq.0,
                    ))));
                }
            }
        }
        through = seq.0;
    }
    if through != at.0 {
        return Ok(Err(drift(
            "bank decision history ends before the selected native prefix",
        )));
    }
    for row in crate::op_witness::vertices_at(db, at)? {
        checkpoint(cx)?;
        if row.labels.iter().any(|kind| families.contains(kind)) && !births.contains_key(&row.vid) {
            return Ok(Err(drift(
                "a visible bank decision or claim lacks a native birth",
            )));
        }
    }
    for (&vid, &(kind, born)) in &births {
        checkpoint(cx)?;
        let Some(row) = db.vertex_at(vid, at)?.map(|row| row.seen_at(at)) else {
            return Ok(Err(drift(
                "an immutable bank birth is absent; deletion cannot release or revive a claim",
            )));
        };
        let Some(original) = db.vertex_at(vid, born)?.map(|row| row.seen_at(born)) else {
            return Ok(Err(drift(
                "a bank decision creating snapshot is unavailable",
            )));
        };
        if row.created_at != born
            || row.retired_at.is_some()
            || row.labels.as_slice() != [kind]
            || original.created_at != born
            || original.birth_ordinal != row.birth_ordinal
            || original.labels != row.labels
            || original.props != row.props
        {
            return Ok(Err(drift(
                "a bank decision or claim differs from its immutable creating row",
            )));
        }
        if let Err(refusal) = verify::native_birth(db, cx, &row, kind)? {
            return Ok(Err(refusal));
        }
    }
    Ok(Ok(births))
}

pub(super) fn history_at<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    at: CommitSeq,
) -> Outcome<BankMatchHistory> {
    checkpoint(cx)?;
    if at > db.frontier()? {
        return Ok(Err(invalid(
            "bank decision history cannot select a future native prefix",
        )));
    }
    let query = cx.query();
    query.with_restriction(|| {
        let births = match births(db, cx, at)? {
            Ok(births) => births,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut confirmations = Vec::new();
        let mut unmatches = Vec::new();
        let mut claims = BTreeSet::new();
        for (&vid, &(kind, _)) in &births {
            checkpoint(cx)?;
            let Some(row) = db.vertex_at(vid, at)?.map(|row| row.seen_at(at)) else {
                return Ok(Err(drift("an authenticated bank birth disappeared")));
            };
            if kind == label::BANK_MATCH {
                match verify::read_metadata_record(db, cx, book, &row, at)? {
                    Ok(recorded) => confirmations.push(recorded),
                    Err(refusal) => return Ok(Err(refusal)),
                }
            } else if kind == label::BANK_UNMATCH {
                match read_unmatch(&row, book.book_id)? {
                    Ok(recorded) => unmatches.push(recorded),
                    Err(refusal) => return Ok(Err(refusal)),
                }
            } else {
                claims.insert(vid);
            }
        }
        confirmations.sort_by_key(|recorded| {
            let line = recorded.confirmation.line_ordinal;
            (recorded.recorded_at, line, recorded.match_vid)
        });
        unmatches.sort_by_key(|recorded| (recorded.recorded_at, recorded.unmatch_vid));
        let named: Vec<_> = confirmations
            .iter()
            .flat_map(|recorded| recorded.confirmation.leg_claim_vids())
            .collect();
        let expected_claims: BTreeSet<_> = named.iter().copied().collect();
        if claims != expected_claims || expected_claims.len() != named.len() {
            return Ok(Err(drift(
                "the immutable bank claim population does not match its confirmations",
            )));
        }
        let active = match fold(db, cx, book, at, &confirmations, &unmatches)? {
            Ok(active) => active,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(BankMatchHistory {
            known_at: at,
            confirmations,
            unmatches,
            active,
        }))
    })
}

/// What the confirmations up to a prefix did with one bank line or cash leg.
#[derive(Default)]
struct Claims {
    /// All of them, released or not, so this is the next one's generation.
    count: u64,
    last_release: Option<(CommitSeq, BankDecisionRef)>,
    /// By confirmation; `None` claims the whole line or leg.
    active: BTreeMap<VId, Option<BankLegPart>>,
}

impl Claims {
    /// How much of a leg of `whole` the active claims leave, in the leg's
    /// own direction. A leg claimed whole has nothing left.
    fn left_of(&self, whole: i128) -> i128 {
        self.left_before(whole, &BTreeSet::new())
    }

    /// The same before the claims in `later` were made.
    fn left_before(&self, whole: i128, later: &BTreeSet<VId>) -> i128 {
        self.active
            .iter()
            .filter(|(confirmation, _)| !later.contains(confirmation))
            .try_fold(whole, |left, (_, claim)| match claim {
                Some(part) if part.leg == whole => left.checked_sub(part.taken),
                _ => None,
            })
            .unwrap_or(0)
    }

    fn admits(&self, part: Option<BankLegPart>) -> bool {
        part.map_or(self.active.is_empty(), |part| {
            part.taken.unsigned_abs() <= self.left_of(part.leg).unsigned_abs()
        })
    }

    fn release_ref(&self) -> Option<BankDecisionRef> {
        self.last_release.map(|(_, release)| release)
    }

    fn reviewed_by(&self, source_known_at: CommitSeq) -> bool {
        self.last_release
            .is_none_or(|(at, _)| source_known_at >= at)
    }

    fn keeps(
        &self,
        generation: u64,
        previous_unmatch: Option<BankDecisionRef>,
        source_known_at: CommitSeq,
        part: Option<BankLegPart>,
    ) -> bool {
        self.admits(part)
            && generation == self.count
            && previous_unmatch == self.release_ref()
            && self.reviewed_by(source_known_at)
    }

    fn release(&mut self, confirmation: VId, at: CommitSeq, release: BankDecisionRef) -> bool {
        self.last_release = Some((at, release));
        self.active.remove(&confirmation).is_some()
    }
}

/// Every claim on every bank line and cash leg at one prefix: the fold that
/// authenticates a history, and the state a publication adds to.
#[derive(Default)]
pub(super) struct ClaimState<'a> {
    confirmed: BTreeMap<VId, &'a BankMatchRecorded>,
    lines: BTreeMap<(Oid, u32), Claims>,
    legs: BTreeMap<(VId, u16), Claims>,
    /// The commit that confirmed each proposal. There is only one.
    proposals: BTreeMap<VId, CommitSeq>,
}

#[derive(Clone, Copy)]
enum Event<'a> {
    Confirmed(&'a BankMatchRecorded),
    Released(&'a BankUnmatchRecorded),
}

/// Every decision in the order it took effect. The lines of one selection
/// share a commit and claim their leg in line order.
fn events<'a>(
    confirmations: &'a [BankMatchRecorded],
    unmatches: &'a [BankUnmatchRecorded],
) -> Vec<Event<'a>> {
    let mut events: Vec<_> = confirmations
        .iter()
        .map(|recorded| {
            let line = recorded.confirmation.line_ordinal;
            let key = (recorded.recorded_at, line, recorded.match_vid);
            (key, Event::Confirmed(recorded))
        })
        .chain(unmatches.iter().map(|recorded| {
            let key = (recorded.recorded_at, 0, recorded.unmatch_vid);
            (key, Event::Released(recorded))
        }))
        .collect();
    events.sort_by_key(|(key, _)| *key);
    events.into_iter().map(|(_, event)| event).collect()
}

impl<'a> ClaimState<'a> {
    pub(super) fn of(history: &'a BankMatchHistory) -> Result<Self, Refusal> {
        let mut state = Self::default();
        for event in events(&history.confirmations, &history.unmatches) {
            state.apply(event)?;
        }
        Ok(state)
    }

    fn apply(&mut self, event: Event<'a>) -> Result<(), Refusal> {
        match event {
            Event::Confirmed(recorded) => {
                let value = &recorded.confirmation;
                self.claim(value)?;
                if let Some(selected) = value.selected()
                    && self
                        .proposals
                        .insert(selected.proposal_entry, recorded.recorded_at)
                        .is_some_and(|at| at != recorded.recorded_at)
                {
                    return Err(drift("one bank match proposal was confirmed twice"));
                }
                self.confirmed.insert(recorded.match_vid, recorded);
                Ok(())
            }
            Event::Released(correction) => self.release(correction),
        }
    }

    /// Add one confirmation, whether recorded or about to be.
    pub(super) fn claim(&mut self, value: &BankMatchConfirmation) -> Result<(), Refusal> {
        let vid = value.vid();
        let line = self
            .lines
            .entry((value.statement_oid, value.line_ordinal))
            .or_default();
        let mut kept = line.keeps(
            value.line_generation(),
            value.previous_line_unmatch(),
            value.source_known_at,
            None,
        );
        line.count += 1;
        line.active.insert(vid, None);
        for leg in value.legs() {
            let claims = self
                .legs
                .entry((leg.entry_ref.vid, leg.leg_ordinal))
                .or_default();
            kept &= claims.keeps(
                leg.generation,
                leg.previous_unmatch,
                value.source_known_at,
                leg.part,
            );
            claims.count += 1;
            claims.active.insert(vid, leg.part);
        }
        if kept {
            Ok(())
        } else {
            Err(drift(
                "a bank confirmation claims a line or cash leg that is taken, skips a generation, or reviews a prefix before the release it needs",
            ))
        }
    }

    fn release(&mut self, correction: &BankUnmatchRecorded) -> Result<(), Refusal> {
        let target = correction.unmatch.target;
        let Some(prior) = self.confirmed.get(&target.vid).copied() else {
            return Err(drift(
                "an Unmatch does not target an earlier native confirmation",
            ));
        };
        let value = &prior.confirmation;
        let at = correction.recorded_at;
        let release = BankDecisionRef {
            vid: correction.unmatch_vid,
            digest: correction.unmatch_digest,
        };
        let mut held = target.digest == prior.match_digest && prior.recorded_at < at;
        let line = self
            .lines
            .entry((value.statement_oid, value.line_ordinal))
            .or_default();
        held &= line.release(target.vid, at, release);
        for leg in value.legs() {
            let claims = self
                .legs
                .entry((leg.entry_ref.vid, leg.leg_ordinal))
                .or_default();
            held &= claims.release(target.vid, at, release);
        }
        if held {
            Ok(())
        } else {
            Err(drift(
                "an Unmatch repeats or differs from an active earlier confirmation",
            ))
        }
    }

    fn active(&self) -> BTreeSet<VId> {
        self.lines
            .values()
            .flat_map(|claims| claims.active.keys().copied())
            .collect()
    }

    /// What is left of a cash leg of `whole` for another selection.
    pub(super) fn left_of_leg(&self, entry: VId, leg_ordinal: u16, whole: i128) -> i128 {
        self.legs
            .get(&(entry, leg_ordinal))
            .map_or(whole, |claims| claims.left_of(whole))
    }

    /// What was left of it before the confirmations in `later`.
    pub(super) fn left_of_leg_before(
        &self,
        (entry, leg_ordinal): (VId, u16),
        whole: i128,
        later: &BTreeSet<VId>,
    ) -> i128 {
        self.legs
            .get(&(entry, leg_ordinal))
            .map_or(whole, |claims| claims.left_before(whole, later))
    }

    /// Where the releases of a leg's active claims would be recorded. A new
    /// part of the leg names the leg's latest release, so its publication
    /// reads each of these as absent: a release that commits first is then a
    /// conflict instead of a claim with an outdated lineage.
    pub(super) fn unrecorded_releases(
        &self,
        book: Id128,
        entry: VId,
        leg_ordinal: u16,
    ) -> Vec<VId> {
        self.legs
            .get(&(entry, leg_ordinal))
            .into_iter()
            .flat_map(|claims| claims.active.keys())
            .filter_map(|claim| self.confirmed.get(claim))
            .map(|recorded| {
                let target = BankDecisionRef {
                    vid: recorded.match_vid,
                    digest: recorded.match_digest,
                };
                unmatch_vid(book, target)
            })
            .collect()
    }

    /// The latest release of a claim on any of these lines or legs, or zero.
    /// Whoever selects them again after it makes a new proposal.
    pub(super) fn latest_release(&self, lines: &[(Oid, u32)], legs: &[(VId, u16)]) -> CommitSeq {
        let lines = lines.iter().filter_map(|line| self.lines.get(line));
        let legs = legs.iter().filter_map(|leg| self.legs.get(leg));
        lines
            .chain(legs)
            .filter_map(|claims| claims.last_release)
            .map(|(at, _)| at)
            .max()
            .unwrap_or(CommitSeq(0))
    }

    /// The generation and release a new confirmation of this line names.
    pub(super) fn next_line(
        &self,
        statement: Oid,
        line_ordinal: u32,
        source_known_at: CommitSeq,
    ) -> Result<(u64, Option<BankDecisionRef>), Refusal> {
        next(
            self.lines.get(&(statement, line_ordinal)),
            None,
            source_known_at,
        )
    }

    /// The same for a cash leg, or for a part of one.
    pub(super) fn next_leg(
        &self,
        entry: VId,
        leg_ordinal: u16,
        part: Option<BankLegPart>,
        source_known_at: CommitSeq,
    ) -> Result<(u64, Option<BankDecisionRef>), Refusal> {
        next(self.legs.get(&(entry, leg_ordinal)), part, source_known_at)
    }
}

/// An exact retry is looked up before this occupancy and fresh-review check.
fn next(
    claims: Option<&Claims>,
    part: Option<BankLegPart>,
    source_known_at: CommitSeq,
) -> Result<(u64, Option<BankDecisionRef>), Refusal> {
    let Some(claims) = claims else {
        return Ok((0, None));
    };
    if !claims.admits(part) {
        return Err(conflict(
            "the bank line or exact cash leg already has an active confirmation",
        ));
    }
    if !claims.reviewed_by(source_known_at) {
        return Err(invalid(
            "a new confirmation must review a source prefix that includes every release permitting reuse",
        ));
    }
    Ok((claims.count, claims.release_ref()))
}

fn fold<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    at: CommitSeq,
    confirmations: &[BankMatchRecorded],
    unmatches: &[BankUnmatchRecorded],
) -> Outcome<Vec<BankMatchRecorded>> {
    let mut state = ClaimState::default();
    for event in events(confirmations, unmatches) {
        checkpoint(cx)?;
        if let Err(refusal) = state.apply(event) {
            return Ok(Err(refusal));
        }
        let correction = match event {
            Event::Confirmed(recorded) if recorded.confirmation.book_id != book.book_id => {
                return Ok(Err(drift("a bank confirmation names another book")));
            }
            Event::Confirmed(_) => continue,
            Event::Released(correction) => correction,
        };
        let target = correction.unmatch.target.vid;
        let mut links = vec![(relation::SUPERSEDES, target)];
        if let Some(prior) = state.confirmed.get(&target) {
            let claims = prior.confirmation.leg_claim_vids();
            links.extend(claims.into_iter().map(|claim| (relation::CITES, claim)));
        }
        links.push((relation::IN_BOOK, book_root()));
        for (kind, destination) in links {
            if let Err(refusal) = verify::edge(
                db,
                cx,
                kind,
                correction.unmatch_vid,
                destination,
                &[],
                correction.recorded_at,
                at,
                edge_id(kind, correction.unmatch_vid, destination),
            )? {
                return Ok(Err(refusal));
            }
        }
    }
    let active = state.active();
    Ok(Ok(confirmations
        .iter()
        .filter(|recorded| active.contains(&recorded.match_vid))
        .cloned()
        .collect()))
}

/// Hold every release that a new confirmation rests on until it commits.
pub(super) fn witness_releases<V: Vfs + Clone>(
    db: &Database<V>,
    txn: &WriteTxn,
    releases: &BTreeSet<BankDecisionRef>,
) -> Outcome<()> {
    for reference in releases {
        let Some(row) = txn.vertex(db, reference.vid)? else {
            return Ok(Err(drift(
                "a required bank release disappeared before reconfirmation",
            )));
        };
        let value = match BankUnmatch::decode(verify::payload(&row)?) {
            Ok(value) => value,
            Err(error) => return Ok(Err(drift(error.to_string()))),
        };
        if value.vid() != reference.vid
            || value.digest()? != reference.digest
            || !same_props(&row.props, &unmatch_props(&value)?)
            || row.labels.as_slice() != [label::BANK_UNMATCH]
        {
            return Ok(Err(drift(
                "a required bank release changed before reconfirmation",
            )));
        }
    }
    Ok(Ok(()))
}

/// Append one explicit correction of an active confirmation. Human Read and
/// Reconcile authority is current and witnessed; original source bytes are not
/// needed to correct a recorded decision. Same-target retries return the first
/// actual correcting principal and publication, even after a later rematch.
pub async fn unmatch_bank_match<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: BankUnmatchRequest,
) -> Outcome<BankUnmatchRecorded> {
    if let Err(denial) = fa_policy::admit_direct_write(capability) {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    if let Err(refusal) = admit_bank_match_history(db, book, capability, None)? {
        return Ok(Err(refusal));
    }
    let profile = capability.sod_profile();
    if profile != Profile::Human {
        return Ok(Err(crate::policy::refusal(
            &fa_policy::Denial::ApproverProfile {
                rule: "bank_match_corrector".into(),
                approver: capability.holder(),
                profile,
                allowed: vec!["Human".into()],
            },
        )));
    }
    if !is_reason(&request.reason) {
        return Ok(Err(Refusal {
            exit: exit::USAGE,
            fix: format!(
                "say why the match is wrong with `--reason <text>`, in 1 to {MAX_BANK_REASON_BYTES} bytes"
            ),
            ..invalid("a released bank match needs a reason")
        }));
    }
    checkpoint(cx)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, cx).await? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = admit_bank_match_history(db, book, capability, None)? {
        return Ok(Err(refusal));
    }
    let head = db.frontier()?;
    let state = match history_at(db, cx, book, head)? {
        Ok(state) => state,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let vid = unmatch_vid(book.book_id, request.target);
    if let Some(previous) = state
        .unmatches
        .iter()
        .find(|recorded| recorded.unmatch_vid == vid)
    {
        let mut previous = previous.clone();
        previous.already_recorded = true;
        return Ok(Ok(previous));
    }
    let Some(target) = state.active.iter().find(|recorded| {
        recorded.match_vid == request.target.vid && recorded.match_digest == request.target.digest
    }) else {
        return Ok(Err(invalid(
            "Unmatch requires the exact digest of an active native confirmation",
        )));
    };
    let mut txn = db.begin(&cx.txn())?;
    if let Err(refusal) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let epoch = crate::policy::epoch_witness(&txn, db)?;
    let claims = target.confirmation.leg_claim_vids();
    for source in [target.match_vid, book_root()].iter().chain(&claims) {
        if txn.vertex(db, *source)?.is_none() {
            txn.abort();
            return Ok(Err(drift(
                "an Unmatch target or original claim disappeared before publication",
            )));
        }
    }
    if txn.vertex(db, vid)?.is_some() {
        txn.abort();
        return Ok(Err(drift("an unexplained Unmatch identity already exists")));
    }
    let value = BankUnmatch {
        book_id: book.book_id,
        target: request.target,
        unmatched_by: capability.holder(),
        unmatching_profile: profile,
        capability_commitment: capability.commitment().map_err(corrupt)?,
        security_policy_epoch: epoch,
        reason: Some(request.reason),
    };
    if BankUnmatch::decode(&value.canonical_bytes()?)? != value {
        return Err(corrupt("the new Unmatch does not round-trip"));
    }
    let mut correction = WriteBatch::new(relation::SUPERSEDES);
    correction.create_vertex(vid, vec![label::BANK_UNMATCH], unmatch_props(&value)?);
    correction.add_edge(
        edge_id(relation::SUPERSEDES, vid, target.match_vid),
        vid,
        target.match_vid,
        vec![],
    );
    let mut sources = WriteBatch::new(relation::CITES);
    for claim in claims {
        sources.add_edge(edge_id(relation::CITES, vid, claim), vid, claim, vec![]);
    }
    let mut membership = WriteBatch::new(relation::IN_BOOK);
    membership.add_edge(
        edge_id(relation::IN_BOOK, vid, book_root()),
        vid,
        book_root(),
        vec![],
    );
    txn.write_ordered(db, vec![correction, sources, membership])?;
    if let Err(denial) = fa_policy::current(capability, db.frontier()?) {
        txn.abort();
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    match txn.commit(db, &cx.commit()).await {
        Ok(recorded_at) => Ok(Ok(value.recorded(recorded_at, false)?)),
        Err(WriteTxnError::Write(
            fgdb::WriteError::FirstCommitterWins { .. }
            | fgdb::WriteError::AlreadyLive { .. }
            | fgdb::WriteError::IdentitySpent { .. }
            | fgdb::WriteError::CompareAndSetMismatch(_),
        )) => Ok(Err(conflict(
            "a bank correction publication witness changed; retry the exact target under current authority",
        ))),
        Err(error) => Err(error.into()),
    }
}
