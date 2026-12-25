use std::collections::BTreeSet;

use fa_model::symbols::property;
use fa_model::{DecodeError, EntryRef, Id128, Oid, Reader, Writer, domain_digest};
use fa_money::{Amount, Side, UnitId};
use fa_policy::{Capability, DecisionCard, DecisionKind, Profile};
use fa_time::DateDay;
use fgdb_delta_types::PropertyKeyId;
use fgdb_types::{CanonicalScalar, CommitSeq, EId, VId};

use super::{
    BankDecisionRef, BankMatchLineage, BankMatchRecorded, BankMatchRequest, invalid,
    leg_generation_vid, match_generation_vid, short_id,
};
use crate::evidence::document_vid;
use crate::genesis::BookContext;
use crate::import::BankImportWitness;
use crate::refusal::{KernelError, Outcome};
use crate::rows::{scalar_bytes, scalar_text};

pub(super) const LINE_DOMAIN: &[u8] = b"fa:bank-line-doc:v1";
const PROPOSAL_DOMAIN: &[u8] = b"fa:reconciliation-match:v1";
const MATCH_DOMAIN: &[u8] = b"fa:bank-match-confirmation:v1";
const MATCH_MAGIC: &[u8; 13] = b"FA-BANK-MATCH";
const EXACT_METHOD: &str = "pinned-exact-one-to-one";
const SELECTED_METHOD: &str = "person-selected";
/// A unique proposal has one candidate and exactly three numeric features.
/// The native replay below additionally checks their complete actual values.
const MAX_CONFIRMED_CARD_BYTES: usize = 1024;

/// The most bank lines, and the most cash legs, one selection names. A leg
/// takes about 140 bytes in the stored confirmation and more, with its text,
/// in the proposal; both must fit one stored value.
pub const MAX_SELECTED_BANK_ITEMS: usize = 64;

/// One bank line and the recorded cash that explains it, as a person
/// confirmed it. `proposer` is the principal the proposal names;
/// `confirmed_by` is the authenticated holder who published this fact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankMatchConfirmation {
    pub book_id: Id128,
    pub manifest_oid: Oid,
    pub manifest_commit: [u8; 32],
    pub statement_oid: Oid,
    pub statement_commit: [u8; 32],
    pub import_run: VId,
    pub import_receipt_hash: [u8; 32],
    pub import_recorded_at: CommitSeq,
    pub account: VId,
    pub line_document_oid: Oid,
    /// The canonical line digest used by Teller, distinct from its Docket OID.
    pub bank_line_oid: Oid,
    pub line_ordinal: u32,
    /// The prefix the decision was reviewed at: the matcher's report for an
    /// exact match, the commit that recorded the proposal for a selection.
    pub source_known_at: CommitSeq,
    pub proposer: VId,
    pub proposal_digest: [u8; 32],
    pub decision: BankMatchDecision,
    pub confirmed_by: VId,
    pub confirming_profile: Profile,
    pub capability_commitment: [u8; 32],
    pub security_policy_epoch: u64,
}

/// Which law the confirmation rests on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BankMatchDecision {
    /// Record major 1: the matcher found exactly one leg for exactly one line,
    /// and the kernel replayed its card.
    Exact(Box<ExactBankMatch>),
    /// Record major 2: a person selected legs, or parts of legs, that add up
    /// to the line.
    Selected(Box<SelectedBankMatch>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExactBankMatch {
    pub entry_ref: EntryRef,
    pub leg_ordinal: u16,
    pub date_window_days: u32,
    pub candidate_ordinal: u64,
    pub decision_card: DecisionCard,
    /// None encodes the exact published v1.0 value. v1.1 retains independent
    /// resource generations and the explicit releases that authorize reuse.
    pub lineage: Option<BankMatchLineage>,
}

/// One bank line of a person's selection. Amounts carry the sign of their
/// effect on the bank account: positive where money came in. Several lines
/// that share one leg are several confirmations of the same proposal, each
/// exact by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedBankMatch {
    /// The entry that recorded the proposal: a person's import run, or a
    /// record in an agent's own draft.
    pub proposal_entry: VId,
    /// The import run's only document. An agent publishes none.
    pub proposal_document: Option<Oid>,
    pub line_amount: Amount,
    /// In the proposal's order, and in the line's unit.
    pub legs: Vec<SelectedBankLeg>,
    pub line_generation: u64,
    pub previous_line_unmatch: Option<BankDecisionRef>,
    /// The book's journaled permission for one person to propose and confirm,
    /// where that is what happened; `None` when two people did.
    pub self_confirmed_under: Option<VId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectedBankLeg {
    pub entry_ref: EntryRef,
    pub leg_ordinal: u16,
    pub part: BankLegPart,
    /// How many confirmations claimed this leg before, whether or not they
    /// were released since.
    pub generation: u64,
    /// The latest release of a claim on this leg, if there was one.
    pub previous_unmatch: Option<BankDecisionRef>,
}

/// What a selection takes of a leg.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BankLegPart {
    pub leg: i128,
    pub taken: i128,
}

/// A cash leg that a confirmation claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BankMatchedLeg {
    pub entry_ref: EntryRef,
    pub leg_ordinal: u16,
    pub generation: u64,
    pub previous_unmatch: Option<BankDecisionRef>,
    /// `None`: all of it, which is the only thing the exact law can take.
    pub part: Option<BankLegPart>,
}

impl SelectedBankMatch {
    /// The laws a selection keeps by itself; the rest needs its sources.
    fn fault(&self, confirmed_by: VId, proposer: VId) -> Option<&'static str> {
        let mut legs = BTreeSet::new();
        let mut sum = Some(0_i128);
        for leg in &self.legs {
            let BankLegPart { leg: whole, taken } = leg.part;
            if whole == 0
                || taken == 0
                || (whole < 0) != (taken < 0)
                || taken.unsigned_abs() > whole.unsigned_abs()
            {
                return Some("bank_match.selected.part");
            }
            if leg.generation == 0 && leg.previous_unmatch.is_some() {
                return Some("bank_match.generation_lineage");
            }
            if !legs.insert((leg.entry_ref.vid, leg.leg_ordinal)) {
                return Some("bank_match.selected.repeated_leg");
            }
            sum = sum.and_then(|sum| sum.checked_add(taken));
        }
        if self.legs.is_empty() || self.legs.len() > MAX_SELECTED_BANK_ITEMS {
            return Some("bank_match.selected.legs");
        }
        if self.line_amount.mantissa == 0 || sum != Some(self.line_amount.mantissa) {
            return Some("bank_match.selected.exact_sum");
        }
        if (self.line_generation == 0) != self.previous_line_unmatch.is_none() {
            return Some("bank_match.generation_lineage");
        }
        if confirmed_by == proposer && self.self_confirmed_under.is_none() {
            return Some("bank_match.selected.confirmer");
        }
        None
    }
}

/// What [`BankMatchConfirmation::new`] adds to the retained line it confirms.
pub(super) struct Decided {
    pub source_known_at: CommitSeq,
    pub proposer: VId,
    pub proposal_digest: [u8; 32],
    pub decision: BankMatchDecision,
}

fn write_reference(w: &mut Writer, reference: &BankDecisionRef) {
    w.u128(reference.vid.0).fixed(&reference.digest);
}

fn read_reference(r: &mut Reader<'_>, what: &'static str) -> Result<BankDecisionRef, DecodeError> {
    Ok(BankDecisionRef {
        vid: VId(r.u128(what)?),
        digest: r.fixed(what)?,
    })
}

fn read_entry_ref(r: &mut Reader<'_>) -> Result<EntryRef, DecodeError> {
    Ok(EntryRef {
        vid: VId(r.u128("bank_match.entry")?),
        entry_digest: r.fixed("bank_match.entry_digest")?,
    })
}

impl BankMatchConfirmation {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let (major, minor) = match &self.decision {
            BankMatchDecision::Exact(exact) => (1, u16::from(exact.lineage.is_some())),
            BankMatchDecision::Selected(_) => (2, 0),
        };
        let mut w = Writer::new();
        w.fixed(MATCH_MAGIC)
            .u16(major)
            .u16(minor)
            .fixed(&self.book_id.0)
            .fixed(&self.manifest_oid.0)
            .fixed(&self.manifest_commit)
            .fixed(&self.statement_oid.0)
            .fixed(&self.statement_commit)
            .u128(self.import_run.0)
            .fixed(&self.import_receipt_hash)
            .u64(self.import_recorded_at.0)
            .u128(self.account.0)
            .fixed(&self.line_document_oid.0)
            .fixed(&self.bank_line_oid.0)
            .u32(self.line_ordinal);
        match &self.decision {
            BankMatchDecision::Exact(exact) => {
                let card = exact
                    .decision_card
                    .canonical_bytes()
                    .map_err(|e| KernelError::Model(e.into()))?;
                w.u128(exact.entry_ref.vid.0)
                    .fixed(&exact.entry_ref.entry_digest)
                    .u16(exact.leg_ordinal)
                    .u64(self.source_known_at.0)
                    .u32(exact.date_window_days)
                    .u64(exact.candidate_ordinal)
                    .u128(self.proposer.0)
                    .fixed(&self.proposal_digest)
                    .bytes(&card);
            }
            BankMatchDecision::Selected(selected) => {
                w.u64(self.source_known_at.0)
                    .u128(self.proposer.0)
                    .fixed(&self.proposal_digest)
                    .u128(selected.proposal_entry.0)
                    .opt(selected.proposal_document.as_ref(), |w, document| {
                        w.fixed(&document.0);
                    })
                    .u32(selected.line_amount.unit.0)
                    .i128(selected.line_amount.mantissa)
                    .list(&selected.legs, |w, leg| {
                        w.u128(leg.entry_ref.vid.0)
                            .fixed(&leg.entry_ref.entry_digest)
                            .u16(leg.leg_ordinal)
                            .i128(leg.part.leg)
                            .i128(leg.part.taken)
                            .u64(leg.generation)
                            .opt(leg.previous_unmatch.as_ref(), write_reference);
                    })
                    .u64(selected.line_generation)
                    .opt(selected.previous_line_unmatch.as_ref(), write_reference)
                    .opt(selected.self_confirmed_under.as_ref(), |w, setting| {
                        w.u128(setting.0);
                    });
            }
        }
        w.u128(self.confirmed_by.0)
            .u8(self.confirming_profile.tag())
            .fixed(&self.capability_commitment)
            .u64(self.security_policy_epoch);
        if let BankMatchDecision::Exact(exact) = &self.decision
            && let Some(lineage) = &exact.lineage
        {
            w.u64(lineage.line_generation)
                .u64(lineage.leg_generation)
                .opt(lineage.previous_line_unmatch.as_ref(), write_reference)
                .opt(lineage.previous_leg_unmatch.as_ref(), write_reference);
        }
        w.finish().map_err(|e| KernelError::Model(e.into()))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(bytes);
        let decoded = Self::read(&mut r)
            .and_then(|decoded| r.finish().map(|()| decoded))
            .map_err(|error| KernelError::Model(error.into()))?;
        if decoded.canonical_bytes()? != bytes {
            return Err(KernelError::Corrupt(
                "bank match has noncanonical bytes".into(),
            ));
        }
        Ok(decoded)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let magic = r.fixed::<13>("bank_match.magic")?;
        let version = (r.u16("bank_match.major")?, r.u16("bank_match.minor")?);
        if magic != *MATCH_MAGIC || !matches!(version, (1, 0 | 1) | (2, 0)) {
            return Err(r.invalid("bank_match.version"));
        }
        let book_id = Id128(r.fixed("bank_match.book_id")?);
        let manifest_oid = Oid(r.fixed("bank_match.manifest_oid")?);
        let manifest_commit = r.fixed("bank_match.manifest_commit")?;
        let statement_oid = Oid(r.fixed("bank_match.statement_oid")?);
        let statement_commit = r.fixed("bank_match.statement_commit")?;
        let import_run = VId(r.u128("bank_match.import_run")?);
        let import_receipt_hash = r.fixed("bank_match.import_receipt_hash")?;
        let import_recorded_at = CommitSeq(r.u64("bank_match.import_recorded_at")?);
        let account = VId(r.u128("bank_match.account")?);
        let line_document_oid = Oid(r.fixed("bank_match.line_document_oid")?);
        let bank_line_oid = Oid(r.fixed("bank_match.bank_line_oid")?);
        let line_ordinal = r.u32("bank_match.line_ordinal")?;
        let Decided {
            source_known_at,
            proposer,
            proposal_digest,
            mut decision,
        } = if version.0 == 1 {
            Self::read_exact(r)?
        } else {
            Self::read_selected(r)?
        };
        let confirmed_by = VId(r.u128("bank_match.confirmed_by")?);
        let confirming_profile = Profile::from_tag(r.u8("bank_match.confirming_profile")?)
            .ok_or_else(|| r.invalid("bank_match.confirming_profile"))?;
        let capability_commitment = r.fixed("bank_match.capability_commitment")?;
        let security_policy_epoch = r.u64("bank_match.security_policy_epoch")?;
        if import_recorded_at.0 == 0 || line_ordinal == 0 || import_recorded_at > source_known_at {
            return Err(r.invalid("bank_match.source_coordinates"));
        }
        if confirming_profile != Profile::Human {
            return Err(r.invalid("bank_match.confirming_profile"));
        }
        match &mut decision {
            BankMatchDecision::Exact(exact) => {
                if version.1 == 1 {
                    let lineage = BankMatchLineage {
                        line_generation: r.u64("bank_match.line_generation")?,
                        leg_generation: r.u64("bank_match.leg_generation")?,
                        previous_line_unmatch: r.opt("bank_match.previous_line_unmatch", |r| {
                            read_reference(r, "bank_match.previous_line_unmatch")
                        })?,
                        previous_leg_unmatch: r.opt("bank_match.previous_leg_unmatch", |r| {
                            read_reference(r, "bank_match.previous_leg_unmatch")
                        })?,
                    };
                    if (lineage.line_generation == 0) != lineage.previous_line_unmatch.is_none()
                        || (lineage.leg_generation == 0) != lineage.previous_leg_unmatch.is_none()
                    {
                        return Err(r.invalid("bank_match.generation_lineage"));
                    }
                    exact.lineage = Some(lineage);
                }
            }
            BankMatchDecision::Selected(selected) => {
                if let Some(fault) = selected.fault(confirmed_by, proposer) {
                    return Err(r.invalid(fault));
                }
            }
        }
        Ok(Self {
            book_id,
            manifest_oid,
            manifest_commit,
            statement_oid,
            statement_commit,
            import_run,
            import_receipt_hash,
            import_recorded_at,
            account,
            line_document_oid,
            bank_line_oid,
            line_ordinal,
            source_known_at,
            proposer,
            proposal_digest,
            decision,
            confirmed_by,
            confirming_profile,
            capability_commitment,
            security_policy_epoch,
        })
    }

    fn read_exact(r: &mut Reader<'_>) -> Result<Decided, DecodeError> {
        let entry_ref = read_entry_ref(r)?;
        let leg_ordinal = r.u16("bank_match.leg_ordinal")?;
        let source_known_at = CommitSeq(r.u64("bank_match.source_known_at")?);
        let date_window_days = r.u32("bank_match.date_window_days")?;
        if date_window_days > i32::MAX as u32 {
            return Err(r.invalid("bank_match.source_coordinates"));
        }
        let candidate_ordinal = r.u64("bank_match.candidate_ordinal")?;
        let proposer = VId(r.u128("bank_match.proposer")?);
        let proposal_digest = r.fixed("bank_match.proposal_digest")?;
        let decision_card = DecisionCard::decode(r.bytes(
            fa_model::limits::MAX_ENTRY_BYTES,
            "bank_match.decision_card",
        )?)?;
        Ok(Decided {
            source_known_at,
            proposer,
            proposal_digest,
            decision: BankMatchDecision::Exact(Box::new(ExactBankMatch {
                entry_ref,
                leg_ordinal,
                date_window_days,
                candidate_ordinal,
                decision_card,
                lineage: None,
            })),
        })
    }

    fn read_selected(r: &mut Reader<'_>) -> Result<Decided, DecodeError> {
        let source_known_at = CommitSeq(r.u64("bank_match.source_known_at")?);
        let proposer = VId(r.u128("bank_match.proposer")?);
        let proposal_digest = r.fixed("bank_match.proposal_digest")?;
        let selected = SelectedBankMatch {
            proposal_entry: VId(r.u128("bank_match.selected.proposal_entry")?),
            proposal_document: r.opt("bank_match.selected.proposal_document", |r| {
                Ok(Oid(r.fixed("bank_match.selected.proposal_document")?))
            })?,
            line_amount: Amount::new(
                UnitId(r.u32("bank_match.selected.unit")?),
                r.i128("bank_match.selected.line_amount")?,
            ),
            legs: r.list(MAX_SELECTED_BANK_ITEMS, "bank_match.selected.legs", |r| {
                Ok(SelectedBankLeg {
                    entry_ref: read_entry_ref(r)?,
                    leg_ordinal: r.u16("bank_match.leg_ordinal")?,
                    part: BankLegPart {
                        leg: r.i128("bank_match.selected.leg_amount")?,
                        taken: r.i128("bank_match.selected.part")?,
                    },
                    generation: r.u64("bank_match.leg_generation")?,
                    previous_unmatch: r.opt("bank_match.previous_leg_unmatch", |r| {
                        read_reference(r, "bank_match.previous_leg_unmatch")
                    })?,
                })
            })?,
            line_generation: r.u64("bank_match.line_generation")?,
            previous_line_unmatch: r.opt("bank_match.previous_line_unmatch", |r| {
                read_reference(r, "bank_match.previous_line_unmatch")
            })?,
            self_confirmed_under: r.opt("bank_match.selected.self_confirmed_under", |r| {
                Ok(VId(r.u128("bank_match.selected.self_confirmed_under")?))
            })?,
        };
        Ok(Decided {
            source_known_at,
            proposer,
            proposal_digest,
            decision: BankMatchDecision::Selected(Box::new(selected)),
        })
    }

    pub fn digest(&self) -> Result<[u8; 32], KernelError> {
        Ok(domain_digest(MATCH_DOMAIN, &[&self.canonical_bytes()?]))
    }

    /// The line's identity and generation, under either law: two decisions
    /// about one line want the same vertex, and only one gets it.
    #[must_use]
    pub fn vid(&self) -> VId {
        match_generation_vid(
            self.book_id,
            self.statement_oid,
            self.line_ordinal,
            self.line_generation(),
        )
    }

    #[must_use]
    pub fn exact(&self) -> Option<&ExactBankMatch> {
        match &self.decision {
            BankMatchDecision::Exact(exact) => Some(exact),
            BankMatchDecision::Selected(_) => None,
        }
    }

    #[must_use]
    pub fn selected(&self) -> Option<&SelectedBankMatch> {
        match &self.decision {
            BankMatchDecision::Exact(_) => None,
            BankMatchDecision::Selected(selected) => Some(selected),
        }
    }

    #[must_use]
    pub fn line_generation(&self) -> u64 {
        match &self.decision {
            BankMatchDecision::Exact(exact) => exact
                .lineage
                .as_ref()
                .map_or(0, |lineage| lineage.line_generation),
            BankMatchDecision::Selected(selected) => selected.line_generation,
        }
    }

    /// The release that made the line available again, if it was claimed before.
    pub(super) fn previous_line_unmatch(&self) -> Option<BankDecisionRef> {
        match &self.decision {
            BankMatchDecision::Exact(exact) => exact.lineage.as_ref()?.previous_line_unmatch,
            BankMatchDecision::Selected(selected) => selected.previous_line_unmatch,
        }
    }

    /// Every cash leg this confirmation claims, and how much of it.
    #[must_use]
    pub fn legs(&self) -> Vec<BankMatchedLeg> {
        match &self.decision {
            BankMatchDecision::Exact(exact) => {
                let lineage = exact.lineage.as_ref();
                vec![BankMatchedLeg {
                    entry_ref: exact.entry_ref,
                    leg_ordinal: exact.leg_ordinal,
                    generation: lineage.map_or(0, |lineage| lineage.leg_generation),
                    previous_unmatch: lineage.and_then(|lineage| lineage.previous_leg_unmatch),
                    part: None,
                }]
            }
            BankMatchDecision::Selected(selected) => selected
                .legs
                .iter()
                .map(|leg| BankMatchedLeg {
                    entry_ref: leg.entry_ref,
                    leg_ordinal: leg.leg_ordinal,
                    generation: leg.generation,
                    previous_unmatch: leg.previous_unmatch,
                    part: Some(leg.part),
                })
                .collect(),
        }
    }

    pub(super) fn leg_claim_vid(&self, leg: &BankMatchedLeg) -> VId {
        leg_generation_vid(
            self.book_id,
            leg.entry_ref.vid,
            leg.leg_ordinal,
            leg.generation,
        )
    }

    /// The claim vertex of every leg, in the order of [`Self::legs`].
    #[must_use]
    pub fn leg_claim_vids(&self) -> Vec<VId> {
        self.legs()
            .iter()
            .map(|leg| self.leg_claim_vid(leg))
            .collect()
    }

    pub(super) fn method(&self) -> &'static str {
        match &self.decision {
            BankMatchDecision::Exact(_) => EXACT_METHOD,
            BankMatchDecision::Selected(_) => SELECTED_METHOD,
        }
    }

    pub(super) fn match_edge_id(&self, leg: &BankMatchedLeg) -> EId {
        let source = document_vid(&self.line_document_oid);
        let target = crate::rows::leg_vid(leg.entry_ref.vid, leg.leg_ordinal);
        if self.exact().is_some_and(|exact| exact.lineage.is_none()) {
            return crate::rows::edge_id(fa_model::symbols::relation::MATCHES, source, target);
        }
        EId(short_id(domain_digest(
            b"fa:eid:bank-match-generation:v1",
            &[
                &self.book_id.0,
                &self.vid().0.to_le_bytes(),
                &source.0.to_le_bytes(),
                &target.0.to_le_bytes(),
            ],
        ))
        .0)
    }

    /// The confirmation of one retained line, attributed to the holder of
    /// `cap`. `line_document` is the line's Docket OID.
    pub(super) fn new(
        book: &BookContext,
        cap: &Capability,
        security_policy_epoch: u64,
        import: &BankImportWitness,
        line_document: Oid,
        line: &BankLine,
        decided: Decided,
    ) -> Result<Self, KernelError> {
        let manifest = import.manifest();
        let capability_commitment = cap
            .commitment()
            .map_err(|e| KernelError::Corrupt(e.to_string()))?;
        Ok(Self {
            book_id: book.book_id,
            manifest_oid: import.manifest_oid(),
            manifest_commit: import.predecessor().manifest_commit,
            statement_oid: manifest.statement_oid,
            statement_commit: manifest.statement_commit,
            import_run: import.receipt().run,
            import_receipt_hash: import.receipt().receipt_hash,
            import_recorded_at: import.receipt().recorded_at,
            account: manifest.account,
            line_document_oid: line_document,
            bank_line_oid: line.oid,
            line_ordinal: line.line_ordinal,
            source_known_at: decided.source_known_at,
            proposer: decided.proposer,
            proposal_digest: decided.proposal_digest,
            decision: decided.decision,
            confirmed_by: cap.holder(),
            confirming_profile: cap.profile(),
            capability_commitment,
            security_policy_epoch,
        })
    }

    pub(super) fn same_request(&self, request: &BankMatchRequest, line: &BankLine) -> bool {
        self.manifest_oid == request.import.manifest_oid()
            && self.manifest_commit == request.import.predecessor().manifest_commit
            && self.statement_oid == request.import.manifest().statement_oid
            && self.statement_commit == request.import.manifest().statement_commit
            && self.import_run == request.import.receipt().run
            && self.import_receipt_hash == request.import.receipt().receipt_hash
            && self.import_recorded_at == request.import.receipt().recorded_at
            && self.account == request.import.manifest().account
            && self.line_document_oid == request.line.oid()
            && self.bank_line_oid == line.oid
            && self.line_ordinal == line.line_ordinal
            && self.source_known_at == request.source_known_at
            && self.proposer == request.proposer
            && self.proposal_digest == request.proposal_digest
            && self.exact().is_some_and(|exact| {
                exact.entry_ref == request.entry_ref
                    && exact.leg_ordinal == request.leg_ordinal
                    && exact.date_window_days == request.date_window_days
                    && exact.candidate_ordinal == request.candidate_ordinal
                    && exact.decision_card == request.decision_card
            })
    }

    pub(super) fn recorded(
        &self,
        recorded_at: CommitSeq,
        already_recorded: bool,
    ) -> Result<BankMatchRecorded, KernelError> {
        Ok(BankMatchRecorded {
            match_vid: self.vid(),
            match_digest: self.digest()?,
            recorded_at,
            already_recorded,
            confirmation: self.clone(),
        })
    }

    pub(super) fn source_vertices(&self) -> Vec<VId> {
        let mut sources = vec![
            document_vid(&self.manifest_oid),
            document_vid(&self.statement_oid),
            document_vid(&self.line_document_oid),
            self.import_run,
        ];
        let mut releases = Vec::new();
        match &self.decision {
            BankMatchDecision::Exact(exact) => {
                sources.push(exact.entry_ref.vid);
                if let Some(lineage) = &exact.lineage {
                    releases.extend([lineage.previous_line_unmatch, lineage.previous_leg_unmatch]);
                }
            }
            BankMatchDecision::Selected(selected) => {
                sources.push(selected.proposal_entry);
                sources.extend(selected.proposal_document.as_ref().map(document_vid));
                sources.extend(selected.self_confirmed_under);
                releases.push(selected.previous_line_unmatch);
                for leg in &selected.legs {
                    sources.push(leg.entry_ref.vid);
                    releases.push(leg.previous_unmatch);
                }
            }
        }
        sources.extend(releases.into_iter().flatten().map(|release| release.vid));
        sources.sort();
        sources.dedup();
        sources
    }
}

/// The bounded bank-line document wire already published by Teller. Private
/// source strings are used only for eligibility; they are not copied into a
/// confirmation record or edge.
pub(super) struct BankLine {
    pub oid: Oid,
    pub statement_oid: Oid,
    pub statement_seq: u64,
    pub line_ordinal: u32,
    pub booking_date: DateDay,
    pub side: Side,
    pub amount: Amount,
    pub reference: String,
}

impl BankLine {
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.bytes(64, "bank_line.domain")? != LINE_DOMAIN {
            return Err(r.invalid("bank_line.domain"));
        }
        let statement_oid = Oid(r.fixed("bank_line.statement_oid")?);
        let statement_seq = r.u64("bank_line.statement_seq")?;
        let line_ordinal = r.u32("bank_line.line_ordinal")?;
        let booking_date = DateDay(r.i32("bank_line.booking_date")?);
        r.i32("bank_line.value_date")?;
        let side = match r.u8("bank_line.side")? {
            0 => Side::Debit,
            1 => Side::Credit,
            _ => return Err(r.invalid("bank_line.side")),
        };
        let unit = UnitId(r.u32("bank_line.unit")?);
        let mantissa = r.i128("bank_line.mantissa")?;
        if mantissa <= 0 {
            return Err(r.invalid("bank_line.mantissa"));
        }
        r.str(fa_model::limits::MAX_MEMO_BYTES, "bank_line.counterparty")?;
        let reference = r
            .str(fa_model::limits::MAX_MEMO_BYTES, "bank_line.reference")?
            .to_string();
        r.finish()?;
        Ok(Self {
            oid: Oid(domain_digest(LINE_DOMAIN, &[bytes])),
            statement_oid,
            statement_seq,
            line_ordinal,
            booking_date,
            side,
            amount: Amount::new(unit, mantissa),
            reference,
        })
    }

    /// What the line did to the account: positive where money came in.
    pub fn cash_effect(&self) -> Option<Amount> {
        let mantissa = match self.side {
            Side::Credit => self.amount.mantissa,
            Side::Debit => self.amount.mantissa.checked_neg()?,
        };
        Some(Amount::new(self.amount.unit, mantissa))
    }
}

/// Exact v1 `ReconciliationMatch` wire for the supported one-to-one shape.
/// Keeping the already published digest lets a reviewer approve the value
/// printed by `bank match`, without changing that report's canonical bytes.
pub(super) fn proposal_digest(
    line: Oid,
    entry: EntryRef,
    candidate: u64,
    proposer: VId,
    card: &DecisionCard,
) -> Result<[u8; 32], KernelError> {
    let bytes = card
        .canonical_bytes()
        .map_err(|e| KernelError::Model(e.into()))?;
    let mut w = Writer::new();
    w.bytes(PROPOSAL_DOMAIN)
        .list(&[line], |w, oid| {
            w.fixed(&oid.0);
        })
        .list(&[entry], |w, entry| {
            w.u128(entry.vid.0).fixed(&entry.entry_digest);
        })
        .opt(Some(&candidate), |w, ordinal| {
            w.u64(*ordinal);
        })
        .u8(0)
        .bytes(&bytes)
        .u128(proposer.0)
        .u8(0);
    let bytes = w.finish().map_err(|e| KernelError::Model(e.into()))?;
    Ok(domain_digest(PROPOSAL_DOMAIN, &[&bytes]))
}

pub(super) fn validate_proposal(request: &BankMatchRequest, line: &BankLine) -> Outcome<()> {
    if let Err(error) = validate_card(&request.decision_card, line.oid) {
        return Ok(Err(invalid(error.to_string())));
    }
    if proposal_digest(
        line.oid,
        request.entry_ref,
        request.candidate_ordinal,
        request.proposer,
        &request.decision_card,
    )? != request.proposal_digest
    {
        return Ok(Err(invalid(
            "the selected proposal digest does not bind this exact bank line, Entry and candidate",
        )));
    }
    Ok(Ok(()))
}

pub(super) fn validate_card(card: &DecisionCard, line: Oid) -> Result<(), KernelError> {
    let bytes = card
        .canonical_bytes()
        .map_err(|e| KernelError::Model(e.into()))?;
    let recognized_features = card.features.iter().all(|feature| {
        let Some(tail) = feature.name.strip_prefix("cand.") else {
            return false;
        };
        let Some((ordinal, name)) = tail.split_once('.') else {
            return false;
        };
        !feature.advisory
            && ordinal
                .parse::<u64>()
                .is_ok_and(|value| value.to_string() == ordinal)
            && match name {
                "date_delta_days" => feature.value >= 0 && feature.value <= i128::from(u32::MAX),
                "ref_exact" | "cp_exact" => matches!(feature.value, 0 | 1),
                _ => false,
            }
    });
    if bytes.len() > MAX_CONFIRMED_CARD_BYTES
        || DecisionCard::decode(&bytes).ok().as_ref() != Some(card)
        || card.decision_kind != DecisionKind::BankMatchHeuristic
        || card.policy_epoch.is_some()
        || !card.used_fallback()
        || card.state.as_slice() != line.0.as_slice()
        || card.verify_replay([0; 32]).is_err()
        || !recognized_features
        || card.candidates.iter().any(|candidate| {
            candidate.action != "match_entry_ordinal" || u64::try_from(candidate.parameter).is_err()
        })
    {
        return Err(KernelError::Corrupt("bank confirmation requires a complete canonical pinned bank DecisionCard with only registered numeric features".into()));
    }
    Ok(())
}

pub(super) fn match_props(
    value: &BankMatchConfirmation,
) -> Result<Vec<(PropertyKeyId, CanonicalScalar)>, KernelError> {
    let mut props = vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes("_fa_payload", value.canonical_bytes()?)?,
        ),
        (
            property::FA_DIGEST,
            scalar_bytes("_fa_digest", value.digest()?.to_vec())?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("book_id", value.book_id.0.to_vec())?,
        ),
        (property::CODE, scalar_text("code", value.method())?),
    ];
    props.sort_by_key(|(key, _)| key.0);
    Ok(props)
}

/// Claim major 1 takes the whole leg; major 2 also states the part it takes.
pub(super) fn claim_props(
    value: &BankMatchConfirmation,
    leg: &BankMatchedLeg,
) -> Result<Vec<(PropertyKeyId, CanonicalScalar)>, KernelError> {
    let mut w = Writer::new();
    w.u16(if leg.part.is_some() { 2 } else { 1 })
        .fixed(&value.book_id.0)
        .u128(value.vid().0)
        .fixed(&value.digest()?)
        .u128(leg.entry_ref.vid.0)
        .fixed(&leg.entry_ref.entry_digest)
        .u16(leg.leg_ordinal);
    if let Some(part) = leg.part {
        w.i128(part.taken);
    }
    let bytes = w.finish().map_err(|e| KernelError::Model(e.into()))?;
    let mut props = vec![
        (property::FA_PAYLOAD, scalar_bytes("_fa_payload", bytes)?),
        (
            property::FA_DIGEST,
            scalar_bytes("_fa_digest", value.digest()?.to_vec())?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("book_id", value.book_id.0.to_vec())?,
        ),
    ];
    props.sort_by_key(|(key, _)| key.0);
    Ok(props)
}

pub(super) fn match_edge_props(
    value: &BankMatchConfirmation,
) -> Result<Vec<(PropertyKeyId, CanonicalScalar)>, KernelError> {
    let mut props = vec![
        (
            property::FA_DIGEST,
            scalar_bytes("_fa_digest", value.digest()?.to_vec())?,
        ),
        (property::CODE, scalar_text("code", value.method())?),
    ];
    props.sort_by_key(|(key, _)| key.0);
    Ok(props)
}
