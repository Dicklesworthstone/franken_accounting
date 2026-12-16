//! Investigator workpaper and authorized read trail for party-scoped legal
//! holds (plan §8.5, §9.7, §14.6; bead fa-newk).
//!
//! Explicitly separates three sections so a recipient or court can distinguish:
//! 1. **Reach rule** (`PartyHoldReachRule`) — the versioned closure rule
//!    (`party-evidence-closure:v1`), authority document OID, authorized purpose,
//!    coverage mode (`Snapshot` vs `Continuing`), coordinate, and canonical
//!    shortest relationship paths;
//! 2. **Observed facts** (`PartyHoldObservedFacts`) — opaque subject metadata,
//!    digests, governed-redaction indicators (never unredacted document bytes
//!    or unrelated party identities), active overlapping holds, covered legs,
//!    confirmed bank-line citations, and the durable `AccessEvent` read trail;
//! 3. **Interpretation** (`PartyHoldInterpretation`) — optional investigator
//!    notes explicitly separated from facts and rules, with explicit
//!    `not_judged` boundaries.

use asupersync::fs::Vfs;
use fa_journal::evidence::DocumentRecord;
use fa_journal::genesis::BookContext;
use fa_journal::refusal::{KernelError, Refusal, code, exit};
use fa_journal::rows::prop;
use fa_journal::{
    ClosurePath, HoldCoverage, PARTY_HOLD_RULE_NAME, PartyBankLineCitation, active_legal_holds_at,
    read_legal_hold, resolve_party_closure_at,
};
use fa_model::symbols::{label, property};
use fa_model::{Id128, Oid, Writer, domain_digest};
use fa_registry::evidence_policy::EvidencePolicy;
use fa_registry::redaction_contracts::RedactionContracts;
use fgdb::Database;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::access_log::{RecordedAccess, log_at};
use crate::{BookError, Outcome};

/// Domain tag for the canonical party-hold workpaper digest.
pub const PARTY_HOLD_WORKPAPER_DIGEST_DOMAIN: &[u8] = b"fa:party-hold-workpaper:v1";
/// Maximum byte length of an investigator interpretation note.
pub const MAX_INTERPRETATION_BYTES: usize = 2048;

/// Inputs to build a replayable party-hold investigator workpaper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartyHoldWorkpaperSpec {
    pub hold_vid: VId,
    /// Optional explicit evaluation coordinate (`placed_at..=head`); defaults
    /// to current book head.
    pub as_known_at: Option<CommitSeq>,
    /// Optional investigator interpretation, kept strictly separate from
    /// observed facts and the reach rule.
    pub interpretation: Option<String>,
}

/// Section 1: the versioned reach rule and canonical relationship paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartyHoldReachRule {
    pub hold_vid: VId,
    pub rule_version: u16,
    pub rule_name: String,
    pub authority_oid: Oid,
    pub authorized_purpose: String,
    pub party_vid: VId,
    pub party_code: String,
    pub branch_id: Id128,
    pub coverage: HoldCoverage,
    pub placed_at: CommitSeq,
    pub source_known_at: CommitSeq,
    pub closure_evaluated_at: CommitSeq,
    pub evaluated_at: CommitSeq,
    pub active: bool,
    pub release_vid: Option<VId>,
    pub released_at: Option<CommitSeq>,
    pub closure_digest: [u8; 32],
    pub paths: Vec<ClosurePath>,
}

/// One opaque held subject in Section 2 (`observed_facts`). Never carries raw
/// document bytes or unrelated party identities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedHeldSubject {
    pub vid: VId,
    pub kind: String,
    pub recorded_at: CommitSeq,
    pub digest: [u8; 32],
    pub document_oid: Option<Oid>,
    pub document_kind: Option<String>,
    pub governed_redaction: bool,
    /// Active holds currently pinning this subject at `HEAD` (shows shared
    /// overlapping holds cleanly).
    pub active_holds: Vec<VId>,
}

/// One durable `AccessEvent` included in the workpaper's authorized read trail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedAccessTrailEntry {
    pub event_vid: VId,
    pub event_digest: [u8; 32],
    pub principal: VId,
    pub principal_name: String,
    pub ops: Vec<String>,
    pub command: String,
    pub request_digest: [u8; 32],
    pub observed_at: CommitSeq,
    pub recorded_at: CommitSeq,
}

impl From<RecordedAccess> for ObservedAccessTrailEntry {
    fn from(r: RecordedAccess) -> Self {
        Self {
            event_vid: r.vid,
            event_digest: r.digest,
            principal: r.record.principal,
            principal_name: r.record.principal_name,
            ops: r.record.ops,
            command: r.record.command,
            request_digest: r.record.request_digest,
            observed_at: r.observed_at,
            recorded_at: r.recorded_at,
        }
    }
}

/// Section 2: observed opaque facts, legs, confirmed bank lines, and durable
/// authorized read trail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartyHoldObservedFacts {
    pub subjects: Vec<ObservedHeldSubject>,
    pub legs: Vec<VId>,
    pub bank_lines: Vec<PartyBankLineCitation>,
    pub access_trail: Vec<ObservedAccessTrailEntry>,
}

/// Section 3: investigator interpretation, explicitly separated from facts and
/// reach rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartyHoldInterpretation {
    pub investigator_note: Option<String>,
    pub claim: String,
    pub not_judged: Vec<String>,
}

/// Complete replayable investigator workpaper for a party-scoped legal hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartyHoldWorkpaper {
    pub reach_rule: PartyHoldReachRule,
    pub observed_facts: PartyHoldObservedFacts,
    pub interpretation: PartyHoldInterpretation,
    pub workpaper_digest: [u8; 32],
}

struct SubjectMeta {
    kind: String,
    recorded_at: CommitSeq,
    digest: [u8; 32],
    document_oid: Option<Oid>,
    document_kind: Option<String>,
    governed_redaction: bool,
}

fn subject_digest_and_meta<V: Vfs + Clone>(
    db: &Database<V>,
    book_id: Id128,
    vid: VId,
    at: CommitSeq,
    evidence_policy: &EvidencePolicy,
    redaction_contracts: &RedactionContracts,
) -> Result<SubjectMeta, BookError> {
    let row = db
        .vertex_at(vid, at)
        .map_err(KernelError::from)?
        .ok_or_else(|| {
            BookError::Kernel(KernelError::Corrupt(format!(
                "held subject {:032x} absent at sequence {}",
                vid.0, at.0
            )))
        })?;
    if row.labels.contains(&label::DOCUMENT) {
        let Some(CanonicalScalar::Bytes(payload)) = prop(&row, property::FA_PAYLOAD) else {
            return Err(BookError::Kernel(KernelError::Corrupt(format!(
                "document {:032x} missing _fa_payload",
                vid.0
            ))));
        };
        let rec = DocumentRecord::decode(payload.as_slice())?;
        let oid = rec.oid();
        let kind_name = evidence_policy
            .kind_by_tag(rec.kind)
            .map(|k| k.name.clone())
            .unwrap_or_else(|| format!("kind:{}", rec.kind));
        let governed = redaction_contracts.for_kind(rec.kind).is_some();
        return Ok(SubjectMeta {
            kind: "Document".to_string(),
            recorded_at: row.created_at,
            digest: rec.doc_commit,
            document_oid: Some(oid),
            document_kind: Some(kind_name),
            governed_redaction: governed,
        });
    }
    if row.labels.contains(&label::ENTRY) {
        let digest = match prop(&row, property::FA_DIGEST) {
            Some(CanonicalScalar::Bytes(b)) if b.as_slice().len() == 32 => {
                let mut out = [0u8; 32];
                out.copy_from_slice(b.as_slice());
                out
            }
            _ => domain_digest(b"fa:entry-vid:v1", &[&book_id.0, &vid.0.to_le_bytes()]),
        };
        return Ok(SubjectMeta {
            kind: "Entry".to_string(),
            recorded_at: row.created_at,
            digest,
            document_oid: None,
            document_kind: None,
            governed_redaction: false,
        });
    }
    if row.labels.contains(&label::PARTY) {
        let digest = match prop(&row, property::FA_DIGEST) {
            Some(CanonicalScalar::Bytes(b)) if b.as_slice().len() == 32 => {
                let mut out = [0u8; 32];
                out.copy_from_slice(b.as_slice());
                out
            }
            _ => domain_digest(b"fa:party-vid:v1", &[&book_id.0, &vid.0.to_le_bytes()]),
        };
        return Ok(SubjectMeta {
            kind: "Party".to_string(),
            recorded_at: row.created_at,
            digest,
            document_oid: None,
            document_kind: None,
            governed_redaction: false,
        });
    }
    Err(BookError::Kernel(KernelError::Corrupt(format!(
        "held subject {:032x} has unexpected labels",
        vid.0
    ))))
}

/// Build the party-hold investigator workpaper after the caller has established
/// whole-book read authority (Doctrine 8).
pub(crate) fn build_party_hold_workpaper<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    spec: &PartyHoldWorkpaperSpec,
) -> Outcome<PartyHoldWorkpaper> {
    if let Some(note) = &spec.interpretation
        && note.len() > MAX_INTERPRETATION_BYTES
    {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!(
                "investigator interpretation exceeds {MAX_INTERPRETATION_BYTES} bytes (got {})",
                note.len()
            ),
            "plan §8.5 (bounded workpaper interpretation note)",
            "shorten --interpretation to at most 2048 bytes",
        )));
    }
    let head = db.frontier().map_err(KernelError::from)?;
    let Some(hold) = read_legal_hold(db, book.book_id, spec.hold_vid)? else {
        return Ok(Err(Refusal::new(
            code::LEGAL_HOLD_UNKNOWN,
            exit::REFUSAL,
            format!("no legal hold {:032x} in this book", spec.hold_vid.0),
            "plan §8.5 (a workpaper names a recorded party legal hold)",
            "pass a hold_vid printed by `fa document hold place --scope party:<code|vid> ...`",
        )));
    };
    let Some(party) = hold.party.as_ref() else {
        return Ok(Err(Refusal::new(
            code::LEGAL_HOLD_SUBJECT,
            exit::REFUSAL,
            format!(
                "legal hold {:032x} is not a party-scoped legal hold",
                spec.hold_vid.0
            ),
            "plan §8.5 (party-hold workpapers apply to holds placed with --scope party:<code|vid>)",
            "use `fa document hold show <hold_vid>` for explicit subject or book-scope holds",
        )));
    };
    let evaluated_at = match spec.as_known_at {
        Some(seq) if seq > head => {
            return Ok(Err(Refusal::new(
                code::LEGAL_HOLD_SUBJECT,
                exit::REFUSAL,
                format!(
                    "sequence {} is not recorded in this book; its head is {}",
                    seq.0, head.0
                ),
                "plan §8.5 (workpaper evaluation requires a recorded coordinate)",
                format!("pass --as-known-at HEAD or a sequence <= {}", head.0),
            )));
        }
        Some(seq) if seq < hold.placed_at => {
            return Ok(Err(Refusal::new(
                code::LEGAL_HOLD_SUBJECT,
                exit::REFUSAL,
                format!(
                    "sequence {} precedes legal hold {:032x} placement at sequence {}",
                    seq.0, hold.hold.0, hold.placed_at.0
                ),
                "plan §8.5 (a hold workpaper cannot evaluate before the hold was placed)",
                format!("pass --as-known-at >= {}", hold.placed_at.0),
            )));
        }
        Some(seq) => seq,
        None => head,
    };

    // Snapshot holds stay frozen at `party.source_known_at`; continuing holds
    // evaluate through `evaluated_at` capped at `released_at` once released.
    let closure_evaluated_at = match party.coverage {
        HoldCoverage::Snapshot => party.source_known_at,
        HoldCoverage::Continuing => match hold.released {
            Some((_, released_at)) => evaluated_at.min(released_at),
            None => evaluated_at,
        },
    };

    let closure = match resolve_party_closure_at(
        db,
        book.book_id,
        party.party_vid,
        &party.party_code,
        closure_evaluated_at,
    )? {
        Ok(c) => c,
        Err(r) => return Ok(Err(r)),
    };

    let evidence_policy =
        EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let redaction_contracts =
        RedactionContracts::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;

    let mut subjects = Vec::with_capacity(closure.subjects.len());
    for &svid in &closure.subjects {
        let meta = subject_digest_and_meta(
            db,
            book.book_id,
            svid,
            closure_evaluated_at,
            &evidence_policy,
            &redaction_contracts,
        )?;
        let active_holds = active_legal_holds_at(db, book.book_id, svid, evaluated_at)?;
        subjects.push(ObservedHeldSubject {
            vid: svid,
            kind: meta.kind,
            recorded_at: meta.recorded_at,
            digest: meta.digest,
            document_oid: meta.document_oid,
            document_kind: meta.document_kind,
            governed_redaction: meta.governed_redaction,
            active_holds,
        });
    }

    let access_trail: Vec<ObservedAccessTrailEntry> = log_at(db, book, CommitSeq(0), evaluated_at)?
        .into_iter()
        .map(ObservedAccessTrailEntry::from)
        .collect();

    let (release_vid, released_at) = match hold.released {
        Some((vid, seq)) if seq <= evaluated_at => (Some(vid), Some(seq)),
        _ => (None, None),
    };

    let reach_rule = PartyHoldReachRule {
        hold_vid: hold.hold,
        rule_version: party.rule_version,
        rule_name: PARTY_HOLD_RULE_NAME.to_string(),
        authority_oid: hold.authority,
        authorized_purpose: party.purpose.clone(),
        party_vid: party.party_vid,
        party_code: party.party_code.clone(),
        branch_id: party.branch_id,
        coverage: party.coverage,
        placed_at: hold.placed_at,
        source_known_at: party.source_known_at,
        closure_evaluated_at,
        evaluated_at,
        active: release_vid.is_none(),
        release_vid,
        released_at,
        closure_digest: closure.closure_digest,
        paths: closure.paths,
    };
    let observed_facts = PartyHoldObservedFacts {
        subjects,
        legs: closure.legs,
        bank_lines: closure.bank_lines,
        access_trail,
    };
    let interpretation = PartyHoldInterpretation {
        investigator_note: spec
            .interpretation
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        claim: "party_hold_closure_workpaper".to_string(),
        not_judged: vec![
            "legal_privilege_determination".to_string(),
            "economic_truth".to_string(),
            "external_completeness".to_string(),
        ],
    };

    let workpaper_digest = compute_workpaper_digest(
        book.book_id,
        &reach_rule,
        &observed_facts,
        &interpretation,
    )?;

    Ok(Ok(PartyHoldWorkpaper {
        reach_rule,
        observed_facts,
        interpretation,
        workpaper_digest,
    }))
}

fn compute_workpaper_digest(
    book_id: Id128,
    reach_rule: &PartyHoldReachRule,
    observed_facts: &PartyHoldObservedFacts,
    interpretation: &PartyHoldInterpretation,
) -> Result<[u8; 32], BookError> {
    let mut w = Writer::new();
    w.u16(1)
        .fixed(&book_id.0)
        .u128(reach_rule.hold_vid.0)
        .u16(reach_rule.rule_version)
        .str(&reach_rule.rule_name)
        .fixed(&reach_rule.authority_oid.0)
        .str(&reach_rule.authorized_purpose)
        .u128(reach_rule.party_vid.0)
        .str(&reach_rule.party_code)
        .fixed(&reach_rule.branch_id.0)
        .u8(reach_rule.coverage.tag())
        .u64(reach_rule.placed_at.0)
        .u64(reach_rule.source_known_at.0)
        .u64(reach_rule.closure_evaluated_at.0)
        .u64(reach_rule.evaluated_at.0)
        .bool(reach_rule.active)
        .opt(reach_rule.release_vid.as_ref(), |w, v| {
            w.u128(v.0);
        })
        .opt(reach_rule.released_at.as_ref(), |w, s| {
            w.u64(s.0);
        })
        .fixed(&reach_rule.closure_digest)
        .list(&observed_facts.subjects, |w, s| {
            w.u128(s.vid.0)
                .str(&s.kind)
                .u64(s.recorded_at.0)
                .fixed(&s.digest)
                .opt(s.document_oid.as_ref(), |w, o| {
                    w.fixed(&o.0);
                })
                .opt(s.document_kind.as_ref(), |w, k| {
                    w.str(k);
                })
                .bool(s.governed_redaction)
                .list(&s.active_holds, |w, h| {
                    w.u128(h.0);
                });
        })
        .list(&observed_facts.legs, |w, l| {
            w.u128(l.0);
        })
        .list(&observed_facts.bank_lines, |w, b| {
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
        .list(&observed_facts.access_trail, |w, a| {
            w.u128(a.event_vid.0)
                .fixed(&a.event_digest)
                .u128(a.principal.0)
                .str(&a.principal_name)
                .list(&a.ops, |w, o| {
                    w.str(o);
                })
                .str(&a.command)
                .fixed(&a.request_digest)
                .u64(a.observed_at.0)
                .u64(a.recorded_at.0);
        })
        .opt(interpretation.investigator_note.as_ref(), |w, n| {
            w.str(n);
        })
        .str(&interpretation.claim)
        .list(&interpretation.not_judged, |w, n| {
            w.str(n);
        });
    let bytes = w
        .finish()
        .map_err(|e| BookError::Kernel(KernelError::Model(e.into())))?;
    Ok(domain_digest(PARTY_HOLD_WORKPAPER_DIGEST_DOMAIN, &[&bytes]))
}
