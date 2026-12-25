//! Deterministic party-scoped legal hold closure (plan §8.5, §14.6; bead fa-newk).
//!
//! Binds a stable `Party` identity (code or 32-hex VId), authority document,
//! authorized purpose, source coordinate, branch, and coverage mode
//! (`Snapshot` vs `Continuing`) to a unique, replayable closure of held
//! `Party`, `Entry`, and `Document` vertices plus intermediate `Leg` and
//! `BankMatch` / bank-line relationship paths.
//!
//! Privacy and reach invariants:
//! - Ambiguous aliases, free-text names, external IDs, and non-Party vertices
//!   refuse (`FA-REF-141`) without disclosing unrelated party identities.
//! - Traversal walks forward from the party's own `DimensionValue` legs, REA
//!   events, supersession/resolution lineages, open-item settlements on the
//!   party's own legs, direct/supplemental evidence, and bank matches on
//!   covered entries' legs.
//! - Traversal NEVER walks backward from a shared `Document` into unrelated
//!   entries or other parties: shared documents are preserved, while unrelated
//!   identities and entries stay outside the closure.

use std::collections::{BTreeMap, BTreeSet};

use fa_model::limits::MAX_LEGAL_HOLD_SUBJECTS;
use fa_model::rea::MAX_REA_NAME_BYTES;
use fa_model::symbols::{label, property, relation};
use fa_model::{
    DecodeError, Entry, EventSpec, Id128, Oid, PARTY_DIMENSION_CODE, Reader, Writer,
    dimension_value_vid, domain_digest,
};
use fgdb::{Database, VertexRow};
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::bank::{BankMatchConfirmation, BankMatchedLeg};
use crate::evidence::{document_vid, stored_supplement};
use crate::genesis::BookContext;
use crate::rea::{ReaSnapshot, read_rea_at};
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::prop;

/// Extension-4 scope tag for a party-scoped legal hold (`fa:legal-hold-scope:v1`).
pub const PARTY_SCOPE: u8 = 3;
/// Version of the deterministic party closure rule.
pub const PARTY_HOLD_RULE_VERSION: u16 = 1;
/// Stable human-readable name of version 1 of the party closure rule.
pub const PARTY_HOLD_RULE_NAME: &str = "party-evidence-closure:v1";
/// Domain tag for the canonical party closure digest.
pub const PARTY_CLOSURE_DIGEST_DOMAIN: &[u8] = b"fa:party-hold-closure:v1";
/// Maximum byte length of an authorized purpose bound to a party hold.
pub const MAX_PARTY_HOLD_PURPOSE_BYTES: usize = 256;
/// Maximum byte length of a party code/selector in a party hold.
pub const MAX_PARTY_HOLD_CODE_BYTES: usize = 128;

/// Coverage mode for a party-scoped legal hold (bead fa-newk).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HoldCoverage {
    /// Pins only the closure resolved at `source_known_at`. Later arrivals are
    /// not covered by this hold.
    Snapshot = 0,
    /// Pins the initial closure resolved at `source_known_at` AND enforces
    /// coverage on later arrivals that enter the party's closure while active.
    Continuing = 1,
}

impl HoldCoverage {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Snapshot => 0,
            Self::Continuing => 1,
        }
    }

    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Snapshot),
            1 => Some(Self::Continuing),
            _ => None,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Snapshot => "snapshot",
            Self::Continuing => "continuing",
        }
    }

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "snapshot" => Some(Self::Snapshot),
            "continuing" => Some(Self::Continuing),
            _ => None,
        }
    }
}

/// Request parameters for placing a party-scoped legal hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartyHoldSpec {
    /// Stable `Party.code` or 32-hex `Party` `VId` (ambiguous aliases refuse).
    pub selector: String,
    /// Whether coverage is frozen at `source_known_at` (`Snapshot`) or also
    /// governs later arrivals (`Continuing`).
    pub coverage: HoldCoverage,
    /// Authorized legal/investigative purpose bound into the scope digest.
    pub purpose: String,
    /// Optional explicit source sequence (`1..=head`); `None` resolves at head.
    pub source_known_at: Option<CommitSeq>,
    /// Branch identity; only `Id128::TRUNK` is admitted for journaled holds.
    pub branch_id: Id128,
}

/// Non-disclosing summary of a party-scoped hold returned by placement so
/// preserve-only callers (holding `hold` without `read`) never observe hidden
/// subject IDs or counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartyHoldSummary {
    pub rule_version: u16,
    pub party_vid: VId,
    pub party_code: String,
    pub branch_id: Id128,
    pub coverage: HoldCoverage,
    pub source_known_at: CommitSeq,
    pub purpose: String,
    pub closure_digest: [u8; 32],
}

impl From<&PartyHoldScope> for PartyHoldSummary {
    fn from(scope: &PartyHoldScope) -> Self {
        Self {
            rule_version: scope.rule_version,
            party_vid: scope.party_vid,
            party_code: scope.party_code.clone(),
            branch_id: scope.branch_id,
            coverage: scope.coverage,
            source_known_at: scope.source_known_at,
            purpose: scope.purpose.clone(),
            closure_digest: scope.closure_digest,
        }
    }
}

/// Journaled party-scoped hold payload stored in extension 4 (`Scope::Party`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartyHoldScope {
    pub rule_version: u16,
    pub party_vid: VId,
    pub party_code: String,
    pub branch_id: Id128,
    pub coverage: HoldCoverage,
    pub source_known_at: CommitSeq,
    pub purpose: String,
    pub closure_digest: [u8; 32],
    /// Strictly ascending holdable subjects (`Party`, `Entry`, `Document`)
    /// resolved at `source_known_at`.
    pub subjects: Vec<VId>,
}

impl PartyHoldScope {
    pub(crate) fn encode_into(&self, w: &mut Writer) {
        w.u8(PARTY_SCOPE)
            .u16(self.rule_version)
            .u128(self.party_vid.0)
            .str(&self.party_code)
            .fixed(&self.branch_id.0)
            .u8(self.coverage.tag())
            .u64(self.source_known_at.0)
            .str(&self.purpose)
            .fixed(&self.closure_digest)
            .list(&self.subjects, |w, s| {
                w.u128(s.0);
            });
    }

    pub(crate) fn decode_from(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let rule_version = r.u16("legal_hold.party.rule_version")?;
        if rule_version != PARTY_HOLD_RULE_VERSION {
            return Err(r.invalid("legal_hold.party.rule_version"));
        }
        let party_vid = VId(r.u128("legal_hold.party.party_vid")?);
        let party_code = r
            .str(MAX_PARTY_HOLD_CODE_BYTES, "legal_hold.party.party_code")?
            .to_string();
        if party_code.is_empty() {
            return Err(r.invalid("legal_hold.party.party_code"));
        }
        let branch_id = Id128(r.fixed("legal_hold.party.branch_id")?);
        let coverage_tag = r.u8("legal_hold.party.coverage")?;
        let coverage = HoldCoverage::from_tag(coverage_tag)
            .ok_or_else(|| r.bad_tag("legal_hold.party.coverage", coverage_tag))?;
        let source_known_at = match r.u64("legal_hold.party.source_known_at")? {
            0 => return Err(r.invalid("legal_hold.party.source_known_at")),
            seq => CommitSeq(seq),
        };
        let purpose = r
            .str(MAX_PARTY_HOLD_PURPOSE_BYTES, "legal_hold.party.purpose")?
            .to_string();
        if purpose.trim().is_empty() {
            return Err(r.invalid("legal_hold.party.purpose"));
        }
        let closure_digest = r.fixed("legal_hold.party.closure_digest")?;
        let subjects = r.list(MAX_LEGAL_HOLD_SUBJECTS, "legal_hold.party.subjects", |r| {
            Ok(VId(r.u128("legal_hold.party.subject")?))
        })?;
        if subjects.is_empty() || !subjects.contains(&party_vid) {
            return Err(r.invalid("legal_hold.party.subjects"));
        }
        if !subjects.windows(2).all(|w| w[0].0 < w[1].0) {
            return Err(r.unsorted("legal_hold.party.subjects"));
        }
        Ok(Self {
            rule_version,
            party_vid,
            party_code,
            branch_id,
            coverage,
            source_known_at,
            purpose,
            closure_digest,
            subjects,
        })
    }
}

/// One deterministic graph step connecting a party to a covered subject.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ClosureStep {
    pub relation: String,
    pub from_vid: VId,
    pub to_vid: VId,
    pub detail: String,
}

/// The canonical shortest (then lexicographically smallest) relationship path
/// proving why a subject belongs to a party's hold closure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosurePath {
    pub subject_vid: VId,
    pub subject_kind: String,
    pub steps: Vec<ClosureStep>,
}

/// A confirmed bank line pulled into a party's hold closure via a covered entry.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PartyBankLineCitation {
    pub match_vid: VId,
    pub statement_oid: Oid,
    pub statement_vid: VId,
    pub line_document_oid: Oid,
    pub bank_line_oid: Oid,
    pub line_ordinal: u32,
    pub entry_vid: VId,
    pub leg_vid: VId,
    pub leg_ordinal: u16,
}

/// The complete deterministic party closure evaluated at one coordinate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartyClosure {
    pub rule_version: u16,
    pub party_vid: VId,
    pub party_code: String,
    pub branch_id: Id128,
    pub evaluated_at: CommitSeq,
    /// Strictly ascending holdable subjects (`Party`, `Entry`, `Document`).
    pub subjects: Vec<VId>,
    /// Strictly ascending covered `Leg` vertices referenced by covered entries.
    pub legs: Vec<VId>,
    /// Strictly ascending confirmed bank-line citations on covered legs.
    pub bank_lines: Vec<PartyBankLineCitation>,
    /// Strictly ascending by `subject_vid`: one canonical path per subject.
    pub paths: Vec<ClosurePath>,
    /// Domain-separated commitment over the rule, coordinate, subjects, legs,
    /// bank lines, and canonical paths.
    pub closure_digest: [u8; 32],
}

/// `vid(cell) = H("fa:vid:legal-hold-party-cell:v1" ‖ book)`: the one book
/// cell listing active `Continuing` party-scoped holds.
#[must_use]
pub fn party_hold_cell_vid(book: Id128) -> VId {
    let d = domain_digest(b"fa:vid:legal-hold-party-cell:v1", &[&book.0]);
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d[..16]);
    VId(u128::from_le_bytes(lo))
}

/// Validate the static shape of [`PartyHoldSpec`] before any storage read.
pub(crate) fn validate_party_spec(spec: &PartyHoldSpec) -> Result<(), Refusal> {
    let selector = spec.selector.trim();
    if selector.is_empty() || selector.len() > MAX_PARTY_HOLD_CODE_BYTES {
        return Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!(
                "party hold selector must be 1..={MAX_PARTY_HOLD_CODE_BYTES} bytes; got {}",
                selector.len()
            ),
            "plan §8.5 (a party hold binds one stable party code or 32-hex Party VId)",
            "pass --scope party:<party_code|32-hex-party-vid>",
        ));
    }
    let purpose = spec.purpose.trim();
    if purpose.is_empty() || purpose.len() > MAX_PARTY_HOLD_PURPOSE_BYTES {
        return Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!(
                "party hold purpose must be 1..={MAX_PARTY_HOLD_PURPOSE_BYTES} non-whitespace bytes"
            ),
            "plan §8.5 (a party hold binds an explicit authorized purpose)",
            "pass --purpose \"<authorized legal or investigative purpose>\"",
        ));
    }
    if spec.branch_id != Id128::TRUNK {
        return Err(Refusal::new(
            code::LEGAL_HOLD_SUBJECT,
            exit::REFUSAL,
            "party holds are supported only on trunk; non-trunk branches are not a supported legal-hold reach",
            "plan §8.5 (legal holds govern committed trunk records in one book and branch)",
            "omit non-trunk branch selectors when placing a legal hold",
        ));
    }
    if spec.source_known_at == Some(CommitSeq(0)) {
        return Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "party hold source coordinate must be at least sequence 1; sequence 0 records nothing",
            "plan §8.5 (a hold resolves against a recorded book coordinate)",
            "pass --as-known-at HEAD or a recorded commit sequence >= 1",
        ));
    }
    Ok(())
}

fn parse_32_hex_vid(text: &str) -> Option<VId> {
    let trimmed = text.strip_prefix("P:").unwrap_or(text);
    if trimmed.len() != 32 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(trimmed, 16).ok().map(VId)
}

/// Resolve `selector` to ONE unambiguous recorded `Party` at `at`.
///
/// Accepts an exact `Party.code` or an exact 32-hex `Party` `VId`. Rejects
/// ambiguous aliases, external IDs, sealed-name lookups, non-Party vertices,
/// and unknown parties with `FA-REF-141` without exposing unrelated identities.
pub fn resolve_party_selector<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    selector: &str,
    at: CommitSeq,
) -> Outcome<(VId, String)> {
    let selector = selector.trim();
    let rea = read_rea_at(db, book, at)?;
    resolve_party_in_snapshot(db, book, &rea, selector, at)
}

fn resolve_party_in_snapshot<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    rea: &ReaSnapshot,
    selector: &str,
    at: CommitSeq,
) -> Outcome<(VId, String)> {
    // 1. Exact Party.code match (unique by construction).
    let code_matches: Vec<(VId, String)> = rea
        .parties
        .values()
        .filter(|p| p.code == selector)
        .map(|p| (p.vid, p.code.clone()))
        .collect();
    if code_matches.len() == 1 {
        return Ok(Ok(code_matches[0].clone()));
    }
    if code_matches.len() > 1 {
        return Ok(Err(Refusal::new(
            code::LEGAL_HOLD_SUBJECT,
            exit::REFUSAL,
            format!(
                "party selector `{selector}` is ambiguous across multiple recorded Party vertices"
            ),
            "plan §8.5 (a party hold must resolve to one unique Party identity)",
            "pass the exact 32-hex Party VId from `fa party list --json`",
        )));
    }

    // 2. Exact 32-hex Party VId match.
    if let Some(vid) = parse_32_hex_vid(selector) {
        if let Some(party) = rea.parties.get(&vid) {
            return Ok(Ok((party.vid, party.code.clone())));
        }
        if let Some(row) = db.vertex_at(vid, at)?
            && !row.labels.contains(&label::PARTY)
        {
            return Ok(Err(Refusal::new(
                code::LEGAL_HOLD_SUBJECT,
                exit::REFUSAL,
                format!("party selector `{selector}` names a recorded vertex that is not a Party"),
                "plan §8.5 (a party hold resolves only a recorded Party identity)",
                "pass a recorded Party code or Party VId; use --subject for individual entries or documents",
            )));
        }
    }

    // 3. Detect alias / ExternalId / sealed-name matches and refuse them without
    // disclosing unrelated identities or counts beyond ambiguity vs non-canonical.
    let mut alias_targets: BTreeSet<VId> = BTreeSet::new();
    for ext in rea.external_ids.values() {
        if rea.parties.contains_key(&ext.target_vid) && ext.plain_id == selector {
            alias_targets.insert(ext.target_vid);
        }
    }
    for party in rea.parties.values() {
        if let Ok(name) = party.name.open(&book.seal_key, MAX_REA_NAME_BYTES)
            && name == selector
        {
            alias_targets.insert(party.vid);
        }
        for (_, ident) in &party.identifiers {
            if let Ok(val) = ident.open(&book.seal_key, MAX_REA_NAME_BYTES)
                && val == selector
            {
                alias_targets.insert(party.vid);
            }
        }
    }
    if alias_targets.len() > 1 {
        return Ok(Err(Refusal::new(
            code::LEGAL_HOLD_SUBJECT,
            exit::REFUSAL,
            format!(
                "party selector `{selector}` is an ambiguous alias matching multiple parties; refusing without widening or disclosing unrelated identities"
            ),
            "plan §8.5 (party holds require one unambiguous stable Party code or VId)",
            "pass the exact registered Party code or 32-hex Party VId",
        )));
    }
    if alias_targets.len() == 1 {
        return Ok(Err(Refusal::new(
            code::LEGAL_HOLD_SUBJECT,
            exit::REFUSAL,
            format!(
                "party selector `{selector}` matches only a non-canonical alias or external identifier, not a stable Party code or VId"
            ),
            "plan §8.5 (party holds require a stable registered Party code or VId, never a mutable alias)",
            "pass the exact registered Party code or 32-hex Party VId",
        )));
    }

    Ok(Err(Refusal::new(
        code::LEGAL_HOLD_SUBJECT,
        exit::REFUSAL,
        format!(
            "party selector `{selector}` does not name a recorded Party at sequence {}",
            at.0
        ),
        "plan §8.5 (a party hold resolves a recorded Party in this book)",
        "record the Party first (`fa party add`) or pass an existing Party code or 32-hex Party VId",
    )))
}

fn sorted_neighbours<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
    rel: fgdb_delta_types::RelationId,
    at: CommitSeq,
    outgoing: bool,
) -> Result<Vec<VId>, KernelError> {
    let mut ns = if outgoing {
        db.neighbours_at(vid, rel, at)?
    } else {
        db.in_neighbours_at(vid, rel, at)?
    };
    ns.sort_by_key(|v| v.0);
    ns.dedup();
    Ok(ns)
}

fn update_best_path(
    best: &mut BTreeMap<VId, Vec<ClosureStep>>,
    vid: VId,
    candidate: Vec<ClosureStep>,
) -> bool {
    match best.get(&vid) {
        None => {
            best.insert(vid, candidate);
            true
        }
        Some(existing) if (candidate.len(), &candidate) < (existing.len(), existing) => {
            best.insert(vid, candidate);
            true
        }
        Some(_) => false,
    }
}

fn decode_book_entry_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book_id: Id128,
    vid: VId,
    at: CommitSeq,
    runs: &mut BTreeMap<VId, crate::migration::RunVisibility>,
) -> Result<Option<(VertexRow, Entry)>, KernelError> {
    let Some(row) = db.vertex_at(vid, at)? else {
        return Ok(None);
    };
    if !row.labels.contains(&label::ENTRY) {
        return Ok(None);
    }
    let entry = crate::entry_storage::decode_at(db, &row, at)?;
    if entry.proposal.book_id != book_id {
        return Ok(None);
    }
    if !crate::migration::visible_at(db, &entry, at, runs)? {
        return Ok(None);
    }
    Ok(Some((row, entry)))
}

fn is_document_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
    at: CommitSeq,
) -> Result<bool, KernelError> {
    Ok(db
        .vertex_at(vid, at)?
        .is_some_and(|row| row.labels.contains(&label::DOCUMENT)))
}

fn decode_bank_match_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book_id: Id128,
    vid: VId,
    at: CommitSeq,
) -> Result<Option<BankMatchConfirmation>, KernelError> {
    let Some(row) = db.vertex_at(vid, at)? else {
        return Ok(None);
    };
    if !row.labels.contains(&label::BANK_MATCH) {
        return Ok(None);
    }
    let Some(CanonicalScalar::Bytes(bytes)) = prop(&row, property::FA_PAYLOAD) else {
        return Err(KernelError::Corrupt(format!(
            "bank match {:032x} carries no _fa_payload",
            vid.0
        )));
    };
    let conf = BankMatchConfirmation::decode(bytes.as_slice())?;
    if conf.book_id != book_id {
        return Ok(None);
    }
    Ok(Some(conf))
}

fn party_events_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book_id: Id128,
    party_vid: VId,
    at: CommitSeq,
) -> Result<Vec<(VId, EventSpec)>, KernelError> {
    let mut events = Vec::new();
    for row in crate::op_witness::vertices_at(db, at)? {
        if !row.labels.contains(&label::EVENT) {
            continue;
        }
        let Some(CanonicalScalar::Bytes(bid)) = prop(&row, property::BOOK_ID) else {
            continue;
        };
        if bid.as_slice() != book_id.0.as_slice() {
            continue;
        }
        let Some(CanonicalScalar::Bytes(bytes)) = prop(&row, property::FA_PAYLOAD) else {
            continue;
        };
        let spec = EventSpec::decode(bytes.as_slice())
            .map_err(|e| KernelError::Corrupt(format!("event {:032x}: {e}", row.vid.0)))?;
        if spec.participants.contains(&party_vid) {
            events.push((row.vid, spec));
        }
    }
    events.sort_by_key(|(v, _)| v.0);
    Ok(events)
}

/// Resolve the complete deterministic closure for `party_vid` at `at`.
///
/// Handles cycles, duplicate/diamond paths, supersession lineages, many-to-many
/// shared documents, supplemental attachments, REA events, and bank matches
/// without ever widening into unrelated parties.
pub fn resolve_party_closure_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book_id: Id128,
    party_vid: VId,
    party_code: &str,
    at: CommitSeq,
) -> Outcome<PartyClosure> {
    let mut subject_paths: BTreeMap<VId, Vec<ClosureStep>> = BTreeMap::new();
    let mut subject_kinds: BTreeMap<VId, &'static str> = BTreeMap::new();
    let mut entry_paths: BTreeMap<VId, Vec<ClosureStep>> = BTreeMap::new();
    let mut queue: BTreeSet<(usize, Vec<ClosureStep>, VId)> = BTreeSet::new();
    let mut covered_legs: BTreeSet<VId> = BTreeSet::new();
    let mut party_tagged_legs: BTreeSet<VId> = BTreeSet::new();
    let mut bank_lines: BTreeSet<PartyBankLineCitation> = BTreeSet::new();
    let mut runs: BTreeMap<VId, crate::migration::RunVisibility> = BTreeMap::new();

    // Seed 1: the Party vertex itself.
    subject_paths.insert(party_vid, Vec::new());
    subject_kinds.insert(party_vid, "Party");

    // Seed 2: Party --REPRESENTS--> DimensionValue <--FOR-- Leg <--HAS_LEG-- Entry.
    let mut dim_vals: BTreeSet<VId> = BTreeSet::new();
    for dv in sorted_neighbours(db, party_vid, relation::REPRESENTS, at, true)? {
        if db
            .vertex_at(dv, at)?
            .is_some_and(|r| r.labels.contains(&label::DIMENSION_VALUE))
        {
            dim_vals.insert(dv);
        }
    }
    let derived_dv = dimension_value_vid(book_id, PARTY_DIMENSION_CODE, party_code);
    if db
        .vertex_at(derived_dv, at)?
        .is_some_and(|r| r.labels.contains(&label::DIMENSION_VALUE))
    {
        dim_vals.insert(derived_dv);
    }

    for dv in dim_vals {
        let step_rep = ClosureStep {
            relation: "REPRESENTS".to_string(),
            from_vid: party_vid,
            to_vid: dv,
            detail: format!("dim:{PARTY_DIMENSION_CODE}={party_code}"),
        };
        for leg_vid in sorted_neighbours(db, dv, relation::FOR, at, false)? {
            if !db
                .vertex_at(leg_vid, at)?
                .is_some_and(|r| r.labels.contains(&label::LEG))
            {
                continue;
            }
            party_tagged_legs.insert(leg_vid);
            covered_legs.insert(leg_vid);
            let step_for = ClosureStep {
                relation: "FOR_INV".to_string(),
                from_vid: dv,
                to_vid: leg_vid,
                detail: "party_leg".to_string(),
            };
            for evid in sorted_neighbours(db, leg_vid, relation::HAS_LEG, at, false)? {
                if decode_book_entry_at(db, book_id, evid, at, &mut runs)?.is_none() {
                    continue;
                }
                let path = vec![
                    step_rep.clone(),
                    step_for.clone(),
                    ClosureStep {
                        relation: "HAS_LEG_INV".to_string(),
                        from_vid: leg_vid,
                        to_vid: evid,
                        detail: "entry_of_party_leg".to_string(),
                    },
                ];
                if update_best_path(&mut entry_paths, evid, path.clone()) {
                    queue.insert((path.len(), path, evid));
                }
            }
        }
    }

    // Seed 3: REA Events in which this Party participates.
    for (ev_vid, ev_spec) in party_events_at(db, book_id, party_vid, at)? {
        let step_part = ClosureStep {
            relation: "EVENT_PARTICIPANT".to_string(),
            from_vid: party_vid,
            to_vid: ev_vid,
            detail: format!("event:{}", ev_spec.code),
        };
        // Entries derived from this Event (`entry --DERIVED_FROM--> event`).
        for derived_evid in sorted_neighbours(db, ev_vid, relation::DERIVED_FROM, at, false)? {
            if decode_book_entry_at(db, book_id, derived_evid, at, &mut runs)?.is_none() {
                continue;
            }
            let path = vec![
                step_part.clone(),
                ClosureStep {
                    relation: "DERIVED_FROM_INV".to_string(),
                    from_vid: ev_vid,
                    to_vid: derived_evid,
                    detail: "entry_derived_from_event".to_string(),
                },
            ];
            if update_best_path(&mut entry_paths, derived_evid, path.clone()) {
                queue.insert((path.len(), path, derived_evid));
            }
        }
        // Documents evidencing this Event.
        for doc_vid in sorted_neighbours(db, ev_vid, relation::EVIDENCED_BY, at, true)? {
            if is_document_at(db, doc_vid, at)? {
                let mut path = vec![step_part.clone()];
                path.push(ClosureStep {
                    relation: "EVIDENCED_BY".to_string(),
                    from_vid: ev_vid,
                    to_vid: doc_vid,
                    detail: "event_evidence".to_string(),
                });
                if update_best_path(&mut subject_paths, doc_vid, path) {
                    subject_kinds.insert(doc_vid, "Document");
                }
            }
        }
    }

    // Fixed-point deterministic BFS over covered Entries.
    let mut expanded_entries: BTreeSet<VId> = BTreeSet::new();
    while let Some((_, path, evid)) = queue.pop_first() {
        // Skip superseded queue item if a strictly shorter/lex-smaller path won.
        if entry_paths.get(&evid).is_some_and(|best| best != &path) {
            continue;
        }
        if update_best_path(&mut subject_paths, evid, path.clone()) {
            subject_kinds.insert(evid, "Entry");
        } else {
            subject_kinds.entry(evid).or_insert("Entry");
        }
        let first_visit = expanded_entries.insert(evid);

        // 1. Supersession and resolution lineages in BOTH directions.
        for (rel, outgoing, label_name) in [
            (relation::SUPERSEDES, true, "SUPERSEDES"),
            (relation::SUPERSEDES, false, "SUPERSEDED_BY"),
            (relation::RESOLVES, true, "RESOLVES"),
            (relation::RESOLVES, false, "RESOLVED_BY"),
        ] {
            for next_evid in sorted_neighbours(db, evid, rel, at, outgoing)? {
                if decode_book_entry_at(db, book_id, next_evid, at, &mut runs)?.is_none() {
                    continue;
                }
                let mut next_path = path.clone();
                next_path.push(ClosureStep {
                    relation: label_name.to_string(),
                    from_vid: evid,
                    to_vid: next_evid,
                    detail: "lineage".to_string(),
                });
                if update_best_path(&mut entry_paths, next_evid, next_path.clone()) {
                    queue.insert((next_path.len(), next_path, next_evid));
                }
            }
        }

        // 2. Direct & cited Evidence Documents (`EVIDENCED_BY`, `CITES`).
        for (rel, rel_name) in [
            (relation::EVIDENCED_BY, "EVIDENCED_BY"),
            (relation::CITES, "CITES"),
        ] {
            for doc_vid in sorted_neighbours(db, evid, rel, at, true)? {
                if is_document_at(db, doc_vid, at)? {
                    let mut doc_path = path.clone();
                    doc_path.push(ClosureStep {
                        relation: rel_name.to_string(),
                        from_vid: evid,
                        to_vid: doc_vid,
                        detail: "entry_evidence".to_string(),
                    });
                    if update_best_path(&mut subject_paths, doc_vid, doc_path) {
                        subject_kinds.insert(doc_vid, "Document");
                    }
                }
            }
        }

        // 3. SupplementalEvidence attached after commit (`SUPPLEMENTS -> Entry`).
        for sup_vid in sorted_neighbours(db, evid, relation::SUPPLEMENTS, at, false)? {
            let Some(sup_row) = db.vertex_at(sup_vid, at)? else {
                continue;
            };
            if !sup_row.labels.contains(&label::SUPPLEMENTAL_EVIDENCE) {
                continue;
            }
            let sup = stored_supplement(&sup_row, Some(book_id))?;
            if sup.entry_ref.vid != evid {
                continue;
            }
            for doc_vid in sorted_neighbours(db, sup_vid, relation::EVIDENCED_BY, at, true)? {
                if is_document_at(db, doc_vid, at)? {
                    let mut doc_path = path.clone();
                    doc_path.push(ClosureStep {
                        relation: "SUPPLEMENTS_INV".to_string(),
                        from_vid: evid,
                        to_vid: sup_vid,
                        detail: "supplemental_evidence".to_string(),
                    });
                    doc_path.push(ClosureStep {
                        relation: "EVIDENCED_BY".to_string(),
                        from_vid: sup_vid,
                        to_vid: doc_vid,
                        detail: "supplement_doc".to_string(),
                    });
                    if update_best_path(&mut subject_paths, doc_vid, doc_path) {
                        subject_kinds.insert(doc_vid, "Document");
                    }
                }
            }
        }

        // 4. All Legs of this covered Entry -> Bank Matches, Bank Statements,
        // and open-item settlements on legs directly tagged with this Party.
        for leg_vid in sorted_neighbours(db, evid, relation::HAS_LEG, at, true)? {
            if !db
                .vertex_at(leg_vid, at)?
                .is_some_and(|r| r.labels.contains(&label::LEG))
            {
                continue;
            }
            covered_legs.insert(leg_vid);

            // Direct `BankStatement --MATCHES--> cash_leg`.
            for stmt_doc_vid in sorted_neighbours(db, leg_vid, relation::MATCHES, at, false)? {
                if is_document_at(db, stmt_doc_vid, at)? {
                    let mut doc_path = path.clone();
                    doc_path.push(ClosureStep {
                        relation: "HAS_LEG".to_string(),
                        from_vid: evid,
                        to_vid: leg_vid,
                        detail: "entry_leg".to_string(),
                    });
                    doc_path.push(ClosureStep {
                        relation: "MATCHES_INV".to_string(),
                        from_vid: leg_vid,
                        to_vid: stmt_doc_vid,
                        detail: "bank_statement_match".to_string(),
                    });
                    if update_best_path(&mut subject_paths, stmt_doc_vid, doc_path) {
                        subject_kinds.insert(stmt_doc_vid, "Document");
                    }
                }
            }

            // `BankMatch --CITES--> leg_vid` (legacy/direct leg citation if present).
            for match_vid in sorted_neighbours(db, leg_vid, relation::CITES, at, false)? {
                let Some(conf) = decode_bank_match_at(db, book_id, match_vid, at)? else {
                    continue;
                };
                for matched in conf.legs() {
                    if crate::rows::leg_vid(matched.entry_ref.vid, matched.leg_ordinal) != leg_vid {
                        continue;
                    }
                    record_bank_match_citation(
                        db,
                        (match_vid, &conf),
                        &matched,
                        at,
                        first_visit,
                        &path,
                        &mut bank_lines,
                        &mut subject_paths,
                        &mut subject_kinds,
                    )?;
                }
            }

            // Open-item settlements on legs directly tagged with this Party.
            if party_tagged_legs.contains(&leg_vid) {
                for (rel, outgoing, rel_name) in [
                    (relation::SETTLES, true, "SETTLES"),
                    (relation::SETTLES, false, "SETTLED_BY"),
                    (relation::UNSETTLES, true, "UNSETTLES"),
                    (relation::UNSETTLES, false, "UNSETTLED_BY"),
                ] {
                    for peer_leg in sorted_neighbours(db, leg_vid, rel, at, outgoing)? {
                        if !db
                            .vertex_at(peer_leg, at)?
                            .is_some_and(|r| r.labels.contains(&label::LEG))
                        {
                            continue;
                        }
                        for peer_evid in
                            sorted_neighbours(db, peer_leg, relation::HAS_LEG, at, false)?
                        {
                            if decode_book_entry_at(db, book_id, peer_evid, at, &mut runs)?
                                .is_none()
                            {
                                continue;
                            }
                            let mut next_path = path.clone();
                            next_path.push(ClosureStep {
                                relation: "HAS_LEG".to_string(),
                                from_vid: evid,
                                to_vid: leg_vid,
                                detail: "party_open_item_leg".to_string(),
                            });
                            next_path.push(ClosureStep {
                                relation: rel_name.to_string(),
                                from_vid: leg_vid,
                                to_vid: peer_leg,
                                detail: "settlement".to_string(),
                            });
                            next_path.push(ClosureStep {
                                relation: "HAS_LEG_INV".to_string(),
                                from_vid: peer_leg,
                                to_vid: peer_evid,
                                detail: "settled_entry".to_string(),
                            });
                            if update_best_path(&mut entry_paths, peer_evid, next_path.clone()) {
                                queue.insert((next_path.len(), next_path, peer_evid));
                            }
                        }
                    }
                }
            }
        }

        // `BankMatch --CITES--> entry_vid` (native bank confirmation wiring in
        // `crates/fa-journal/src/bank.rs`): records the exact confirmed bank
        // line & cash leg and pulls the statement, line, manifest and any
        // proposal documents into the party's hold closure. A match may hold
        // legs of several entries; only this entry's belong to the party.
        for match_vid in sorted_neighbours(db, evid, relation::CITES, at, false)? {
            let Some(conf) = decode_bank_match_at(db, book_id, match_vid, at)? else {
                continue;
            };
            for matched in conf.legs() {
                if matched.entry_ref.vid != evid {
                    continue;
                }
                covered_legs.insert(crate::rows::leg_vid(evid, matched.leg_ordinal));
                record_bank_match_citation(
                    db,
                    (match_vid, &conf),
                    &matched,
                    at,
                    first_visit,
                    &path,
                    &mut bank_lines,
                    &mut subject_paths,
                    &mut subject_kinds,
                )?;
            }
        }
    }

    if subject_paths.len() > MAX_LEGAL_HOLD_SUBJECTS {
        return Ok(Err(Refusal::new(
            code::LEGAL_HOLD_SUBJECT,
            exit::REFUSAL,
            format!(
                "party `{party_code}` resolved {} holdable subjects, exceeding max_legal_hold_subjects ({MAX_LEGAL_HOLD_SUBJECTS})",
                subject_paths.len()
            ),
            "plan §8.5 (bounded legal hold subject closure)",
            "place a book-scope hold (--through HEAD) or split the preservation boundary",
        )));
    }

    let subjects: Vec<VId> = subject_paths.keys().copied().collect();
    let legs: Vec<VId> = covered_legs.into_iter().collect();
    let bank_lines_vec: Vec<PartyBankLineCitation> = bank_lines.into_iter().collect();
    let paths: Vec<ClosurePath> = subject_paths
        .into_iter()
        .map(|(subject_vid, steps)| ClosurePath {
            subject_vid,
            subject_kind: (*subject_kinds.get(&subject_vid).unwrap_or(&"Entry")).to_string(),
            steps,
        })
        .collect();

    let closure_digest = compute_closure_digest(
        book_id,
        PARTY_HOLD_RULE_VERSION,
        party_vid,
        party_code,
        Id128::TRUNK,
        at,
        &subjects,
        &legs,
        &bank_lines_vec,
        &paths,
    )?;

    Ok(Ok(PartyClosure {
        rule_version: PARTY_HOLD_RULE_VERSION,
        party_vid,
        party_code: party_code.to_string(),
        branch_id: Id128::TRUNK,
        evaluated_at: at,
        subjects,
        legs,
        bank_lines: bank_lines_vec,
        paths,
        closure_digest,
    }))
}

#[allow(clippy::too_many_arguments)]
fn record_bank_match_citation<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    (match_vid, conf): (VId, &BankMatchConfirmation),
    matched: &BankMatchedLeg,
    at: CommitSeq,
    first_visit: bool,
    path: &[ClosureStep],
    bank_lines: &mut BTreeSet<PartyBankLineCitation>,
    subject_paths: &mut BTreeMap<VId, Vec<ClosureStep>>,
    subject_kinds: &mut BTreeMap<VId, &'static str>,
) -> Result<(), KernelError> {
    let evid = matched.entry_ref.vid;
    let leg_vid = crate::rows::leg_vid(evid, matched.leg_ordinal);
    let stmt_vid = document_vid(&conf.statement_oid);
    if first_visit {
        bank_lines.insert(PartyBankLineCitation {
            match_vid,
            statement_oid: conf.statement_oid,
            statement_vid: stmt_vid,
            line_document_oid: conf.line_document_oid,
            bank_line_oid: conf.bank_line_oid,
            line_ordinal: conf.line_ordinal,
            entry_vid: evid,
            leg_vid,
            leg_ordinal: matched.leg_ordinal,
        });
    }
    let proposal = conf.selected().and_then(|value| value.proposal_document);
    let documents = [
        (
            conf.statement_oid,
            format!("bank_statement:line:{}", conf.line_ordinal),
        ),
        (
            conf.line_document_oid,
            format!("bank_line_doc:line:{}", conf.line_ordinal),
        ),
        (
            conf.manifest_oid,
            format!("bank_manifest:line:{}", conf.line_ordinal),
        ),
    ]
    .into_iter()
    .chain(proposal.map(|oid| {
        let line = conf.line_ordinal;
        (oid, format!("bank_match_proposal:line:{line}"))
    }));
    for (doc_oid, role_detail) in documents {
        let doc_vid = document_vid(&doc_oid);
        if is_document_at(db, doc_vid, at)? {
            let mut doc_path = path.to_vec();
            doc_path.push(ClosureStep {
                relation: "HAS_LEG".to_string(),
                from_vid: evid,
                to_vid: leg_vid,
                detail: format!("leg:{}", matched.leg_ordinal),
            });
            doc_path.push(ClosureStep {
                relation: "BANK_MATCH".to_string(),
                from_vid: leg_vid,
                to_vid: match_vid,
                detail: format!("line_ordinal:{}", conf.line_ordinal),
            });
            doc_path.push(ClosureStep {
                relation: "CITES".to_string(),
                from_vid: match_vid,
                to_vid: doc_vid,
                detail: role_detail,
            });
            if update_best_path(subject_paths, doc_vid, doc_path) {
                subject_kinds.insert(doc_vid, "Document");
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compute_closure_digest(
    book_id: Id128,
    rule_version: u16,
    party_vid: VId,
    party_code: &str,
    branch_id: Id128,
    evaluated_at: CommitSeq,
    subjects: &[VId],
    legs: &[VId],
    bank_lines: &[PartyBankLineCitation],
    paths: &[ClosurePath],
) -> Result<[u8; 32], KernelError> {
    let mut w = Writer::new();
    w.u16(rule_version)
        .fixed(&book_id.0)
        .fixed(&branch_id.0)
        .u128(party_vid.0)
        .str(party_code)
        .u64(evaluated_at.0)
        .list(subjects, |w, s| {
            w.u128(s.0);
        })
        .list(legs, |w, l| {
            w.u128(l.0);
        })
        .list(bank_lines, |w, b| {
            w.u128(b.match_vid.0)
                .fixed(&b.statement_oid.0)
                .u128(b.statement_vid.0)
                .fixed(&b.line_document_oid.0)
                .fixed(&b.bank_line_oid.0)
                .u32(b.line_ordinal)
                .u128(b.entry_vid.0)
                .u128(b.leg_vid.0)
                .u16(b.leg_ordinal);
        })
        .list(paths, |w, p| {
            w.u128(p.subject_vid.0)
                .str(&p.subject_kind)
                .list(&p.steps, |w, st| {
                    w.str(&st.relation)
                        .u128(st.from_vid.0)
                        .u128(st.to_vid.0)
                        .str(&st.detail);
                });
        });
    let bytes = w.finish().map_err(|e| KernelError::Model(e.into()))?;
    Ok(domain_digest(PARTY_CLOSURE_DIGEST_DOMAIN, &[&bytes]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn party_hold_scope_roundtrips_and_rejects_malformed() {
        let party = VId(10);
        let scope = PartyHoldScope {
            rule_version: PARTY_HOLD_RULE_VERSION,
            party_vid: party,
            party_code: "P-412".to_string(),
            branch_id: Id128::TRUNK,
            coverage: HoldCoverage::Continuing,
            source_known_at: CommitSeq(7),
            purpose: "SEC inquiry 2026-04".to_string(),
            closure_digest: [0xAB; 32],
            subjects: vec![VId(5), party, VId(42)],
        };
        let mut w = Writer::new();
        scope.encode_into(&mut w);
        let bytes = w.finish().expect("encode");
        let mut r = Reader::new(&bytes);
        assert_eq!(r.u8("tag").expect("tag"), PARTY_SCOPE);
        let decoded = PartyHoldScope::decode_from(&mut r).expect("decode");
        r.finish().expect("no trailing");
        assert_eq!(decoded, scope);

        // Unsorted subjects must fail decoding.
        let mut bad = scope.clone();
        bad.subjects = vec![VId(42), party];
        let mut bw = Writer::new();
        bad.encode_into(&mut bw);
        let bad_bytes = bw.finish().expect("encode");
        let mut br = Reader::new(&bad_bytes);
        let _ = br.u8("tag").expect("tag");
        assert!(PartyHoldScope::decode_from(&mut br).is_err());

        // Missing party_vid in subjects must fail decoding.
        let mut missing_party = scope;
        missing_party.subjects = vec![VId(5), VId(42)];
        let mut mw = Writer::new();
        missing_party.encode_into(&mut mw);
        let missing_bytes = mw.finish().expect("encode");
        let mut mr = Reader::new(&missing_bytes);
        let _ = mr.u8("tag").expect("tag");
        assert!(PartyHoldScope::decode_from(&mut mr).is_err());
    }

    #[test]
    fn validate_party_spec_rejects_empty_and_non_trunk_before_storage() {
        let ok = PartyHoldSpec {
            selector: "P-412".to_string(),
            coverage: HoldCoverage::Snapshot,
            purpose: "Audit inquiry".to_string(),
            source_known_at: None,
            branch_id: Id128::TRUNK,
        };
        assert!(validate_party_spec(&ok).is_ok());

        let mut bad_branch = ok.clone();
        bad_branch.branch_id = Id128([9u8; 16]);
        assert!(validate_party_spec(&bad_branch).is_err());

        let mut bad_purpose = ok.clone();
        bad_purpose.purpose = "   ".to_string();
        assert!(validate_party_spec(&bad_purpose).is_err());

        let mut bad_seq = ok;
        bad_seq.source_known_at = Some(CommitSeq(0));
        assert!(validate_party_spec(&bad_seq).is_err());
    }
}
