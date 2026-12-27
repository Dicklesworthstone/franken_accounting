//! The canonical immutable entry (plan §4.2, §4.6, Appendix A `fa:entry:v1`).
//!
//! One vertex carries the whole accounting fact: ordered legs inline, the
//! proposal every approval binds, and the envelope that commits it. Two
//! digests:
//!
//! - `proposal_digest = BLAKE3("fa:entry-proposal:v1" ‖ canonical(proposal))`
//!   over every field except the envelope fields (`plan_certificate_oid`,
//!   `approvals`) and the two digests;
//! - `entry_digest   = BLAKE3("fa:entry:v1" ‖ proposal_digest ‖ canonical(plan_certificate_oid) ‖ canonical(approvals))`,
//!   the committed envelope.
//!
//! The graph is acyclic by construction: the dry-run certificate is computed
//! over a plan that contains `proposal_digest`, so its oid can only live in
//! the envelope; approvals bind `proposal_digest`, never `entry_digest`.
//! Changing one leg changes `proposal_digest`, so an approval no longer binds
//! and the commit is refused (FA-INV-10).
//!
//! Erasable fields are committed by their full wire bytes (digest, subject,
//! nonce, ciphertext), which erasure never changes. A *semantic* transcript
//! — the same encoding with each erasable field replaced by its opened
//! plaintext — exists only in memory for the kernel's retry decision
//! (`EntryPayload::semantic_digest`); it is never stored or logged.
//!
//! What this module checks is *structure*: bounds, class/leg shape, sorted
//! collections, consistent `unit_totals`, digest integrity. The accounting
//! laws (balance per unit, leaf-only, period admissibility, evidence minima)
//! belong to the kernel's laws step and are not re-derived here.

mod control;
mod wire;

pub use control::{ControlPayload, IntakeSource};
pub use wire::{
    ALLOCATION_EXTENSION, APPLICATION_TERMS_EXTENSION, APPLICATION_TERMS_SCHEMA_MINOR,
    ASSET_CHARGE_EXTENSION, ASSET_CHARGE_SCHEMA_MINOR, ASSET_DISPOSAL_EXTENSION,
    ASSET_IMPAIRMENT_EXTENSION, AUTO_REVERSE_EXTENSION, BALANCING_EXTENSION, BaseTotals,
    CAPABILITY_BODY_EXTENSION, CASE_APPROVAL_EXTENSION, CASE_DETERMINATION_EXTENSION,
    CASE_DISCLOSURE_EXTENSION, CASE_DISCLOSURE_SCHEMA_MINOR, CASE_MEMBER_EXTENSION,
    CASE_POSTED_EXTENSION, CASE_REHEARSAL_EXTENSION, CASH_FLOW_POLICY, CASH_FLOW_POLICY_MINOR,
    CLOSE_RUN_EXTENSION, CLOSE_RUN_SCHEMA_MINOR, ControlKind, DATE_BASIS_EXTENSION,
    DOCUMENT_CLAIM_EXTENSION, DOCUMENTATION_COMPLETION_EXTENSION, DRAFT_BODY_EXTENSION,
    DRAFT_INTENT_EXTENSION, Disposition, ENGAGEMENT_CARRY_FORWARD_EXTENSION,
    ENGAGEMENT_PROCEDURE_RUN_EXTENSION, ENGAGEMENT_PROFILE_EXTENSION, ENTRY_DIGEST_DOMAIN,
    EVENT_REF_EXTENSION, EXTENSIONS_MINOR, EXTERNAL_SUBLEDGER_EXTENSION, EntryClass, EntryError,
    EntryOrigin, EntryScope, EvidenceRef, ExternalId, FX_CARRYING_TRANSFER_EXTENSION,
    FX_ITEM_CARRYING_SCHEMA_MINOR, FX_REVALUATION_EXTENSION, FX_SETTLEMENT_TERMS_EXTENSION,
    FX_SETTLEMENT_TERMS_SCHEMA_MINOR, FX_SETTLEMENT_VALUATION_EXTENSION, FxCarryingTransferBasis,
    INTERCOMPANY_PAIRS_EXTENSION, INTERCOMPANY_PAIRS_SCHEMA_MINOR, KNOWN_EXTENSION_TAGS,
    LEGAL_HOLD_SCOPE_EXTENSION, LOT_DISPOSAL_EXTENSION, LOT_DISPOSAL_SCHEMA_MINOR, LegPayload,
    OBLIGATION_MATURITY_EXTENSION, PRIOR_PERIOD_ADJUSTMENT_EXTENSION,
    PRIOR_PERIOD_ADJUSTMENT_SCHEMA_MINOR, PRIOR_PERIOD_ERROR_EXTENSION, PRODUCTION_BATES_EXTENSION,
    PRODUCTION_PROFILE_EXTENSION, PROPORTIONAL_POST_EXTENSION, PROPORTIONAL_POST_SCHEMA_MINOR,
    PROPOSAL_DIGEST_DOMAIN, PROPOSED_ADJUSTMENT_EXTENSION, Pending, PriorPeriodAdjustment,
    RECURRING_OCCURRENCE_EXTENSION, RECURRING_SCHEDULE_EXTENSION, RESTATEMENT_CASE_EXTENSION,
    RULE_INPUTS_EXTENSION, Residual, SAMPLE_DRAW_EXTENSION, SCENARIO_BODY_EXTENSION,
    SCENARIO_INTENT_EXTENSION, SCHEMA_MAJOR, SCHEMA_MAJOR_SCOPE_AWARE, SCHEMA_MINOR,
    SEMANTIC_DIGEST_DOMAIN, STATEMENT_ISSUANCE_EXTENSION, ScheduleTrigger, Settlement,
    Supersession, SupersessionKind, Tag, TagValue, UnitTotal, VALUATION_ADJUSTMENT_EXTENSION,
    YEAR_END_CLOSE_EXTENSION,
};

use fa_money::Side;
use fa_time::DateDay;
use fgdb_crypto::Hasher;
use fgdb_types::VId;

use crate::canon::{DecodeError, EncodeError, Reader, Writer, strictly_ascending};
use crate::erasable::{Canonical, Erasable, SealKey};
use crate::ids::{ApprovalRef, EntryRef, Id128, Oid, PeriodRef};
use crate::limits::*;

use wire::{
    Sink, decode_amount, decode_day, decode_oid, encode_amount, encode_day, encode_oid, invalid,
};

/// Extensions that describe an entry and change nothing it posts: its source
/// event, that rule's inputs, its due date and its document. `fa-verify`
/// keeps its own copy of this list (`report::metadata`).
pub const DESCRIPTIVE_EXTENSIONS: [u16; 4] = [
    EVENT_REF_EXTENSION,
    RULE_INPUTS_EXTENSION,
    OBLIGATION_MATURITY_EXTENSION,
    DOCUMENT_CLAIM_EXTENSION,
];

// ---------------------------------------------------------------------------
// The proposal
// ---------------------------------------------------------------------------

/// Every entry field except the envelope (`plan_certificate_oid`,
/// `approvals`) and the two digests: what an approval binds (plan §4.6
/// `EntryProposal`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryPayload {
    pub schema_minor: u16,
    pub book_id: Id128,
    pub branch_id: Id128,
    pub class: EntryClass,
    pub effective_date: DateDay,
    pub document_date: Option<DateDay>,
    pub description: Erasable<String>,
    pub effective_period: Option<PeriodRef>,
    pub legs: Vec<LegPayload>,
    pub control: Option<ControlPayload>,
    /// Sorted by `unit_id`; equal to [`EntryPayload::fold_unit_totals`].
    pub unit_totals: Vec<UnitTotal>,
    pub base_totals: Option<BaseTotals>,
    pub idempotency_key: Vec<u8>,
    pub origin: EntryOrigin,
    pub principal_ref: VId,
    pub session_ref: Option<VId>,
    /// Sorted strictly by `(document_oid, doc_commit, role)`.
    pub evidence: Vec<EvidenceRef>,
    pub supersession: Vec<Supersession>,
    pub pending: Option<Pending>,
    /// Sorted strictly by `(system, id.field_digest)`.
    pub external_ids: Vec<ExternalId>,
    /// Sorted strictly by `key`.
    pub tags: Vec<Tag>,
    /// Additive-minor extensions: `(tag, bytes)` strictly ascending by tag.
    /// A reader at this crate's minor admits only registered tags
    /// (`KNOWN_EXTENSION_TAGS`); a payload written at a higher minor may carry
    /// tags this reader does not know, which it preserves byte-for-byte (the
    /// digests cover them) and skips in meaning. Fields land here first and
    /// move into the positional layout only at a major bump.
    pub extensions: Vec<(u16, Vec<u8>)>,
}

impl EntryPayload {
    /// The per-unit debit and credit sums over `legs`, sorted by unit, with
    /// checked arithmetic.
    pub fn fold_unit_totals(legs: &[LegPayload]) -> Result<Vec<UnitTotal>, EntryError> {
        let mut totals: Vec<UnitTotal> = Vec::new();
        for leg in legs {
            let idx = match totals.binary_search_by_key(&leg.amount.unit.0, |t| t.unit_id) {
                Ok(i) => i,
                Err(i) => {
                    totals.insert(
                        i,
                        UnitTotal {
                            unit_id: leg.amount.unit.0,
                            debits: 0,
                            credits: 0,
                        },
                    );
                    i
                }
            };
            let t = &mut totals[idx];
            let slot = match leg.side {
                Side::Debit => &mut t.debits,
                Side::Credit => &mut t.credits,
            };
            *slot = slot
                .checked_add(leg.amount.mantissa)
                .ok_or(EntryError::Overflow)?;
        }
        Ok(totals)
    }

    /// [`Self::validate`] for a payload this build is about to write: it also
    /// refuses a `schema_minor` above [`SCHEMA_MINOR`] (fa-hoi5). Reading
    /// still accepts a newer writer's minor and preserves its unknown
    /// extensions (the additive-minor law); writing one would journal
    /// extensions this build never validated.
    pub fn validate_for_write(&self) -> Result<(), EntryError> {
        self.validate()?;
        self.check_writer_minor()
    }

    fn check_writer_minor(&self) -> Result<(), EntryError> {
        if self.schema_minor > SCHEMA_MINOR {
            return Err(invalid(
                "schema_minor",
                "a writer seals only the schema minors it knows; register a new extension instead of claiming a newer minor",
            ));
        }
        Ok(())
    }

    /// Structural validation (not the accounting laws).
    pub fn validate(&self) -> Result<(), EntryError> {
        if !self.class.is_registered() {
            return Err(invalid("class", "not a registered entry class"));
        }
        if self.class.is_control() {
            if !self.legs.is_empty() {
                return Err(invalid("legs", "a control class carries no legs"));
            }
            match &self.control {
                None => {
                    return Err(invalid(
                        "control",
                        "a control class carries a control payload",
                    ));
                }
                Some(ControlPayload::ReservationRelease) => {
                    return Err(invalid(
                        "control",
                        "ReservationRelease rides only a Resolution",
                    ));
                }
                Some(c) => c.validate()?,
            }
            if self.pending.is_some() {
                return Err(invalid(
                    "pending",
                    "a control class carries no pending block",
                ));
            }
        } else if self.class == EntryClass::RESOLUTION {
            // Disposition-sensitive arity (plan §5.4).
            let Some(Pending {
                timeout_ns: None,
                resolution_of: Some(_),
                disposition: Some(disposition),
            }) = &self.pending
            else {
                return Err(invalid(
                    "pending",
                    "a Resolution names resolution_of and a disposition, and carries no timeout",
                ));
            };
            match disposition {
                Disposition::Posts { source_ordinals } => {
                    if self.control.is_some() {
                        return Err(invalid(
                            "control",
                            "Resolution(Posts) carries no control payload",
                        ));
                    }
                    if self.legs.len() < 2 || self.legs.len() > MAX_LEGS_PER_ENTRY {
                        return Err(invalid(
                            "legs",
                            "Resolution(Posts) posts a balanced sub-vector of at least two legs",
                        ));
                    }
                    if source_ordinals.len() != self.legs.len()
                        || !strictly_ascending(source_ordinals, |o| *o)
                        || source_ordinals
                            .iter()
                            .any(|o| usize::from(*o) >= MAX_LEGS_PER_ENTRY)
                    {
                        return Err(invalid(
                            "pending.disposition",
                            "source_ordinals is parallel to legs, in range, and strictly ascending",
                        ));
                    }
                }
                Disposition::Voids | Disposition::Expires { .. } => {
                    if !self.legs.is_empty() {
                        return Err(invalid("legs", "Resolution(Voids|Expires) carries no legs"));
                    }
                    if self.control != Some(ControlPayload::ReservationRelease) {
                        return Err(invalid(
                            "control",
                            "Resolution(Voids|Expires) carries control = ReservationRelease",
                        ));
                    }
                }
            }
        } else {
            if self.control.is_some() {
                return Err(invalid(
                    "control",
                    "a posting class carries no control payload",
                ));
            }
            let single_sided_statistical = self.legs.len() == 1
                && matches!(
                    self.class,
                    EntryClass::ORIGINAL
                        | EntryClass::ADJUSTING
                        | EntryClass::REVERSAL
                        | EntryClass::MIGRATION
                )
                && fa_money::UnitRegistry::with_defaults()
                    .get(self.legs[0].amount.unit)
                    .map_or(
                        self.legs[0].amount.unit.0 >= 11,
                        fa_money::Unit::allows_single_sided,
                    );
            if self.legs.len() < 2 && !single_sided_statistical {
                return Err(invalid("legs", "a posting class has at least two legs"));
            }
            if self.legs.len() > MAX_LEGS_PER_ENTRY {
                return Err(invalid("legs", "exceeds max_legs_per_entry"));
            }
            match (&self.pending, self.class == EntryClass::PENDING) {
                (None, false) => {}
                (
                    Some(Pending {
                        resolution_of: None,
                        disposition: None,
                        ..
                    }),
                    true,
                ) => {}
                (Some(_), true) => {
                    return Err(invalid(
                        "pending",
                        "a Pending carries neither resolution_of nor a disposition",
                    ));
                }
                (Some(_), false) => {
                    return Err(invalid(
                        "pending",
                        "only Pending and Resolution carry a pending block",
                    ));
                }
                (None, true) => {
                    return Err(invalid("pending", "a Pending carries a pending block"));
                }
            }
        }
        if self.extensions.len() > MAX_EXTENSIONS
            || self
                .extensions
                .iter()
                .any(|(_, b)| b.len() > MAX_EXTENSION_BYTES)
            || !strictly_ascending(&self.extensions, |(t, _)| *t)
        {
            return Err(invalid(
                "extensions",
                "must be strictly ascending by tag and within max_extensions / max_extension_bytes",
            ));
        }
        if self.schema_minor < EXTENSIONS_MINOR && !self.extensions.is_empty() {
            return Err(invalid(
                "extensions",
                "a minor-0 payload has no extension block; write schema_minor >= 1",
            ));
        }
        if self.schema_minor <= SCHEMA_MINOR
            && self
                .extensions
                .iter()
                .any(|(t, _)| !KNOWN_EXTENSION_TAGS.contains(t))
        {
            return Err(invalid(
                "extensions",
                "an unregistered extension tag at this schema minor",
            ));
        }
        crate::cash_flow_policy::validate_entry(self)?;
        crate::intercompany::validate_entry(self)?;
        if self
            .extensions
            .iter()
            .any(|(t, b)| *t == EVENT_REF_EXTENSION && b.len() != 48)
        {
            return Err(invalid(
                "extensions.event_ref",
                "fa:event-ref:v1 requires 48 bytes (event_vid u128 LE || event_digest [u8; 32])",
            ));
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(tag, _)| *tag == APPLICATION_TERMS_EXTENSION)
        {
            if self.schema_minor < APPLICATION_TERMS_SCHEMA_MINOR
                || !matches!(
                    self.class,
                    EntryClass::ORIGINAL | EntryClass::ADJUSTING | EntryClass::REVERSAL
                )
                || (self.class != EntryClass::REVERSAL
                    && !matches!(&self.origin, EntryOrigin::Intent { .. }))
            {
                return Err(invalid(
                    "extensions.application_terms",
                    "requires an Original/Adjusting Intent or its exact Reversal at schema minor 9 or later",
                ));
            }
            let terms = crate::ApplicationTerms::decode(bytes).map_err(|_| {
                invalid(
                    "extensions.application_terms",
                    "requires canonical version-1 cash, applying and typed difference bindings",
                )
            })?;
            terms.validate_shape(self.legs.len())?;
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(tag, _)| *tag == FX_SETTLEMENT_TERMS_EXTENSION)
        {
            if self.schema_minor < FX_SETTLEMENT_TERMS_SCHEMA_MINOR
                || !matches!(
                    self.class,
                    EntryClass::ORIGINAL | EntryClass::ADJUSTING | EntryClass::REVERSAL
                )
                || (self.class != EntryClass::REVERSAL
                    && !matches!(&self.origin, EntryOrigin::Intent { .. }))
                || self
                    .extensions
                    .iter()
                    .any(|(tag, _)| *tag == APPLICATION_TERMS_EXTENSION)
            {
                return Err(invalid(
                    "extensions.fx_settlement_terms",
                    "requires an Original/Adjusting Intent or exact Reversal at minor 10, without base-only application terms",
                ));
            }
            let terms = crate::FxSettlementTerms::decode(bytes).map_err(|_| {
                invalid(
                    "extensions.fx_settlement_terms",
                    "requires canonical version-2 component and difference-pair bindings",
                )
            })?;
            terms.validate_shape(self.legs.len())?;
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(tag, _)| *tag == CLOSE_RUN_EXTENSION)
        {
            if self.schema_minor < CLOSE_RUN_SCHEMA_MINOR || self.class != EntryClass::CLOSE_CONTROL
            {
                return Err(invalid(
                    "extensions.close_run",
                    "a close-run definition requires CloseControl at schema minor 8 or later",
                ));
            }
            let body = crate::close_run::CloseRunBody::decode(bytes).map_err(|_| {
                invalid(
                    "extensions.close_run",
                    "invalid immutable close-run task graph",
                )
            })?;
            if body.book_id != self.book_id
                || !matches!(
                    &self.control,
                    Some(ControlPayload::LifecycleTransition {
                        object_ref,
                        from: 0,
                        to: 1,
                        ..
                    }) if *object_ref == crate::ids::close_run_vid(body.book_id, &body.name)
                )
            {
                return Err(invalid(
                    "extensions.close_run",
                    "the graph belongs to this book and its own OpenRun transition",
                ));
            }
        }
        if self.class == EntryClass::CLOSE_CONTROL && self.schema_minor < CLOSE_RUN_SCHEMA_MINOR {
            return Err(invalid(
                "class",
                "CloseControl requires schema minor 8 or later",
            ));
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(tag, _)| *tag == CASE_DISCLOSURE_EXTENSION)
            && bytes.starts_with(&2u16.to_le_bytes())
            && (self.schema_minor < CASE_DISCLOSURE_SCHEMA_MINOR
                || self.class != EntryClass::CASE_CONTROL)
        {
            return Err(invalid(
                "extensions.case_disclosure",
                "a version-2 disclosure requires CaseControl at schema minor 7 or later",
            ));
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(t, _)| *t == OBLIGATION_MATURITY_EXTENSION)
        {
            crate::obligation::validate_terms(bytes, &self.legs)
                .map_err(|(what, why)| invalid(what, why))?;
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(t, _)| *t == VALUATION_ADJUSTMENT_EXTENSION)
        {
            crate::valuation::validate_terms(bytes).map_err(|(what, why)| invalid(what, why))?;
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(t, _)| *t == PROPORTIONAL_POST_EXTENSION)
        {
            if self.schema_minor < PROPORTIONAL_POST_SCHEMA_MINOR
                || self.class != EntryClass::RESOLUTION
                || !matches!(
                    self.pending.as_ref().and_then(|p| p.disposition.as_ref()),
                    Some(Disposition::Posts { .. })
                )
            {
                return Err(invalid(
                    "extensions.proportional_post",
                    "a proportional-post basis belongs only to Resolution(Posts) at schema minor 2 or later",
                ));
            }
            crate::proportional::ProportionalPostBasis::decode(bytes).map_err(|_| {
                invalid(
                    "extensions.proportional_post",
                    "unknown law/version or malformed bounded exact-rate basis",
                )
            })?;
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(t, _)| *t == PRIOR_PERIOD_ADJUSTMENT_EXTENSION)
        {
            if self.schema_minor < PRIOR_PERIOD_ADJUSTMENT_SCHEMA_MINOR
                || !matches!(
                    self.class,
                    EntryClass::ORIGINAL
                        | EntryClass::ADJUSTING
                        | EntryClass::PRIOR_PERIOD_ADJUSTMENT
                )
            {
                return Err(invalid(
                    "extensions.prior_period_adjustment",
                    "a prior-period-adjustment basis belongs to a case posting or its Original/Adjusting rehearsal at schema minor 3 or later",
                ));
            }
            PriorPeriodAdjustment::decode(bytes).map_err(|_| {
                invalid(
                    "extensions.prior_period_adjustment",
                    "unknown version or malformed bounded historical PeriodRef",
                )
            })?;
        }
        if let (Some((_, bytes)), EntryOrigin::Rule { event_ref, .. }) = (
            self.extensions
                .iter()
                .find(|(t, _)| *t == EVENT_REF_EXTENSION),
            &self.origin,
        ) {
            let mut vid_bytes = [0u8; 16];
            vid_bytes.copy_from_slice(&bytes[..16]);
            if VId(u128::from_le_bytes(vid_bytes)) != *event_ref {
                return Err(invalid(
                    "extensions.event_ref",
                    "must match EntryOrigin::Rule event_ref when both are present",
                ));
            }
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(tag, _)| *tag == YEAR_END_CLOSE_EXTENSION)
            && (self.class != EntryClass::CLOSING
                || !matches!(&self.origin, EntryOrigin::Intent { intent_kind: 1, .. })
                || crate::closing::YearEndCloseBasis::decode(bytes).is_err())
        {
            return Err(invalid(
                "extensions.year_end_close",
                "requires a canonical intrinsic YearEndClose basis on a Closing PostEntry intent",
            ));
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(tag, _)| *tag == FX_REVALUATION_EXTENSION)
            && (self.class != EntryClass::REVALUATION
                || !matches!(&self.origin, EntryOrigin::Intent { intent_kind: 1, .. })
                || crate::revaluation::FxRevaluationBasis::decode(bytes).is_err())
        {
            return Err(invalid(
                "extensions.fx_revaluation",
                "requires a canonical source-bound FX revaluation basis on a Revaluation PostEntry intent",
            ));
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(tag, _)| *tag == FX_REVALUATION_EXTENSION)
            && crate::revaluation::FxRevaluationBasis::decode(bytes)
                .is_ok_and(|basis| basis.item_allocation.is_some())
            && self.schema_minor < FX_ITEM_CARRYING_SCHEMA_MINOR
        {
            return Err(invalid(
                "extensions.fx_revaluation",
                "allocated item carrying values require schema minor 4 or later",
            ));
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(tag, _)| *tag == FX_SETTLEMENT_VALUATION_EXTENSION)
            && (self.schema_minor < FX_ITEM_CARRYING_SCHEMA_MINOR
                || self.base_totals.is_none()
                || !matches!(
                    self.class,
                    EntryClass::ORIGINAL | EntryClass::ADJUSTING | EntryClass::REVERSAL
                )
                || crate::revaluation::FxSettlementValuationBasis::decode(bytes).is_err())
        {
            return Err(invalid(
                "extensions.fx_settlement_valuation",
                "requires functional totals and a canonical allocated-carrying settlement basis on Original, Adjusting or an exact Reversal at schema minor 4 or later",
            ));
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(tag, _)| *tag == LOT_DISPOSAL_EXTENSION)
            && (self.schema_minor < LOT_DISPOSAL_SCHEMA_MINOR
                || !matches!(
                    self.class,
                    EntryClass::ORIGINAL | EntryClass::ADJUSTING | EntryClass::REVERSAL
                )
                || crate::LotDisposalBasis::decode(bytes).is_err())
        {
            return Err(invalid(
                "extensions.lot_disposal",
                "requires a canonical law-bound lot disposal or its exact Reversal at schema minor 5 or later",
            ));
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(tag, _)| *tag == ASSET_CHARGE_EXTENSION)
            && (self.schema_minor < ASSET_CHARGE_SCHEMA_MINOR
                || !matches!(self.class, EntryClass::ADJUSTING | EntryClass::REVERSAL)
                || crate::AssetChargeBasis::decode(bytes).is_err())
        {
            return Err(invalid(
                "extensions.asset_charge",
                "requires a canonical source-bound asset charge on Adjusting or its exact Reversal at schema minor 6 or later",
            ));
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(tag, _)| *tag == ASSET_DISPOSAL_EXTENSION)
            && (self.schema_minor < ASSET_CHARGE_SCHEMA_MINOR
                || !matches!(self.class, EntryClass::ADJUSTING | EntryClass::REVERSAL)
                || crate::AssetDisposalSpec::decode(bytes).is_err())
        {
            return Err(invalid(
                "extensions.asset_disposal",
                "requires a canonical source-bound asset disposal on Adjusting or its exact Reversal at schema minor 6 or later",
            ));
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(tag, _)| *tag == ASSET_IMPAIRMENT_EXTENSION)
            && (self.schema_minor < ASSET_CHARGE_SCHEMA_MINOR
                || !matches!(self.class, EntryClass::ADJUSTING | EntryClass::REVERSAL)
                || crate::AssetImpairmentSpec::decode(bytes).is_err())
        {
            return Err(invalid(
                "extensions.asset_impairment",
                "requires a canonical source-bound asset impairment on Adjusting or its exact Reversal at schema minor 6 or later",
            ));
        }
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(tag, _)| *tag == DOCUMENT_CLAIM_EXTENSION)
            && (self.schema_minor < EXTENSIONS_MINOR
                || crate::DocumentClaimExtension::decode(bytes).is_err())
        {
            return Err(invalid(
                "extensions.document_claim",
                "requires a canonical document-claim extension at schema minor 1 or later",
            ));
        }
        for leg in &self.legs {
            leg.validate()?;
        }
        if self.unit_totals != Self::fold_unit_totals(&self.legs)? {
            return Err(EntryError::TotalsMismatch);
        }
        if self.idempotency_key.is_empty() || self.idempotency_key.len() > MAX_IDEMPOTENCY_KEY_BYTES
        {
            return Err(invalid(
                "idempotency_key",
                "1..=max_idempotency_key_bytes bytes",
            ));
        }
        if self
            .effective_period
            .as_ref()
            .is_some_and(|p| !p.within_bounds())
        {
            return Err(invalid("effective_period", "exceeds max_period_ref_bytes"));
        }
        // Sealed fields are bounded by the plaintext limits the decoder
        // enforces; a field that cannot be read back is never encoded.
        if !self.description.fits(MAX_DESCRIPTION_BYTES) {
            return Err(invalid("description", "exceeds max_description_bytes"));
        }
        if self
            .external_ids
            .iter()
            .any(|e| !e.id.fits(MAX_EXTERNAL_ID_BYTES))
        {
            return Err(invalid("external_ids.id", "exceeds max_external_id_bytes"));
        }
        if self
            .tags
            .iter()
            .any(|t| !t.value.fits(MAX_TAG_BYTES_VALUE + 1))
        {
            return Err(invalid("tags.value", "exceeds max_tag_bytes_value"));
        }
        if let EntryOrigin::Migration {
            source_system,
            source_id,
            source_entered_by,
            source_approved_by,
            ..
        } = &self.origin
        {
            if source_system.len() > MAX_SYSTEM_BYTES {
                return Err(invalid(
                    "origin.migration",
                    "source_system exceeds max_system_bytes",
                ));
            }
            if !source_id.fits(MAX_EXTERNAL_ID_BYTES)
                || [source_entered_by, source_approved_by]
                    .into_iter()
                    .flatten()
                    .any(|e| !e.fits(MAX_EXTERNAL_ID_BYTES))
            {
                return Err(invalid(
                    "origin.migration",
                    "a migrated source field exceeds max_external_id_bytes",
                ));
            }
        }
        if let Some(b) = &self.base_totals {
            if b.rate_doc_oids.len() > MAX_RATE_DOCS
                || !strictly_ascending(&b.rate_doc_oids, |o| *o)
            {
                return Err(invalid(
                    "base_totals.rate_doc_oids",
                    "must be strictly ascending and within max_rate_docs",
                ));
            }
            if b.residual
                .is_some_and(|r| usize::from(r.leg_ordinal) >= self.legs.len())
            {
                return Err(invalid(
                    "base_totals.residual",
                    "leg_ordinal names a leg that does not exist",
                ));
            }
        }
        if self.evidence.len() > MAX_EVIDENCE_PER_ENTRY
            || !strictly_ascending(&self.evidence, |e| *e)
        {
            return Err(invalid(
                "evidence",
                "must be strictly ascending and within max_evidence_per_entry",
            ));
        }
        if self.supersession.len() > MAX_SUPERSESSION_PER_ENTRY {
            return Err(invalid(
                "supersession",
                "exceeds max_supersession_per_entry",
            ));
        }
        if self.external_ids.len() > MAX_EXTERNAL_IDS
            || self
                .external_ids
                .iter()
                .any(|x| x.system.len() > MAX_SYSTEM_BYTES)
            || !strictly_ascending(&self.external_ids, |x| {
                (x.system.clone(), x.id.field_digest())
            })
        {
            return Err(invalid(
                "external_ids",
                "must be strictly ascending by (system, id digest) and within bounds",
            ));
        }
        let tag_bytes: usize = self.tags.iter().fold(0usize, |acc, t| {
            acc.saturating_add(t.key.len())
                .saturating_add(t.value.wire_len())
        });
        if self.tags.len() > MAX_TAGS
            || tag_bytes > MAX_TAGS_BYTES
            || self
                .tags
                .iter()
                .any(|t| t.key.is_empty() || t.key.len() > MAX_TAG_KEY_BYTES)
            || !strictly_ascending(&self.tags, |t| t.key.clone())
        {
            return Err(invalid(
                "tags",
                "must be strictly ascending by key and within max_tags / max_tags_bytes",
            ));
        }
        Ok(())
    }

    /// Derive the registered Book or Period scope of this proposal from its
    /// entry class and control payload (plan §7.1, `fa-0hs4.18`).
    pub fn resolved_scope(&self) -> Result<EntryScope, EntryError> {
        if !self.class.is_registered() {
            return Err(invalid("class", "not a registered entry class"));
        }
        if self.class.is_control() {
            match self.class.control_scope() {
                Some(fa_registry::ControlScope::Period) => Ok(EntryScope::Period),
                Some(fa_registry::ControlScope::Book) => Ok(EntryScope::Book),
                _ => Err(invalid("class", "unclassified control scope")),
            }
        } else {
            Ok(EntryScope::Period)
        }
    }

    /// Structural and scope-aware validation for `SCHEMA_MAJOR_SCOPE_AWARE` (v2):
    /// Period-scoped entries require `Some(posting_date)`; Book-scoped controls
    /// require `None` posting date and `None` `effective_period`, and must carry
    /// a supported control payload matching their class scope.
    pub fn validate_scope_v2(
        &self,
        posting_date: Option<DateDay>,
    ) -> Result<EntryScope, EntryError> {
        self.validate()?;
        let scope = self.resolved_scope()?;
        if let Some(control) = &self.control {
            if !control.is_supported() {
                return Err(invalid(
                    "control",
                    "unsupported control payload is refused in schema major 2",
                ));
            }
            if self.class == EntryClass::PERIOD_CONTROL
                && !matches!(control, ControlPayload::PeriodTransition { .. })
            {
                return Err(invalid(
                    "control",
                    "PeriodControl requires a PeriodTransition payload in schema major 2",
                ));
            }
            if self.class.is_book_scoped_control()
                && matches!(control, ControlPayload::PeriodTransition { .. })
            {
                return Err(invalid(
                    "control",
                    "PeriodTransition belongs only to PeriodControl",
                ));
            }
        }
        match scope {
            EntryScope::Period => {
                if posting_date.is_none() {
                    return Err(invalid(
                        "effective_date",
                        "period-scoped entry requires a posting date in schema major 2",
                    ));
                }
            }
            EntryScope::Book => {
                if posting_date.is_some() {
                    return Err(invalid(
                        "effective_date",
                        "book-scoped control must not carry a posting date in schema major 2",
                    ));
                }
                if self.effective_period.is_some() {
                    return Err(invalid(
                        "effective_period",
                        "book-scoped control must not carry an effective period in schema major 2",
                    ));
                }
            }
        }
        Ok(scope)
    }

    fn encode_into(
        &self,
        w: &mut Writer,
        sink: &mut Sink<'_>,
        major: u16,
        posting_date: Option<DateDay>,
    ) {
        w.u16(major)
            .u16(self.schema_minor)
            .fixed(&self.book_id.0)
            .fixed(&self.branch_id.0)
            .u16(self.class.0);
        if major == SCHEMA_MAJOR_SCOPE_AWARE {
            w.opt(posting_date.as_ref(), encode_day);
        } else {
            encode_day(w, &self.effective_date);
        }
        w.opt(self.document_date.as_ref(), encode_day);
        sink.erasable(w, &self.description, MAX_DESCRIPTION_BYTES);
        w.opt(self.effective_period.as_ref(), |w, p| p.encode(w));
        w.list(&self.legs, |w, l| l.encode(w, sink));
        w.opt(self.control.as_ref(), |w, c| c.encode(w))
            .list(&self.unit_totals, |w, t| {
                w.u32(t.unit_id).i128(t.debits).i128(t.credits);
            })
            .opt(self.base_totals.as_ref(), |w, b| {
                w.u32(b.unit_id).i128(b.debits).i128(b.credits);
                encode_oid(w, &b.fx_law_oid);
                w.list(&b.rate_doc_oids, encode_oid)
                    .opt(b.residual.as_ref(), |w, r| {
                        w.u16(r.leg_ordinal);
                        encode_amount(w, &r.amount);
                    });
            })
            .bytes(&self.idempotency_key);
        self.origin.encode(w, sink);
        w.u128(self.principal_ref.0)
            .opt(self.session_ref.as_ref(), |w, v| {
                w.u128(v.0);
            })
            .list(&self.evidence, |w, e| {
                encode_oid(w, &e.document_oid);
                w.fixed(&e.doc_commit).u8(e.role);
            })
            .list(&self.supersession, |w, s| {
                s.target.encode(w);
                w.u8(s.kind as u8).u16(s.reason_code);
            });
        match &self.pending {
            None => {
                w.u8(0);
            }
            Some(p) => {
                w.u8(1)
                    .opt(p.timeout_ns.as_ref(), |w, t| {
                        w.u64(*t);
                    })
                    .opt(p.resolution_of.as_ref(), |w, r| r.encode(w));
                match &p.disposition {
                    None => {
                        w.u8(0);
                    }
                    Some(Disposition::Posts { source_ordinals }) => {
                        // Tag 3: the sub-vector representation of plan §5.4.
                        // Tag 0 (`posted_legs`) is retired, never reread.
                        w.u8(1).u8(3);
                        w.list(source_ordinals, |w, o| {
                            w.u16(*o);
                        });
                    }
                    Some(Disposition::Voids) => {
                        w.u8(1).u8(1);
                    }
                    Some(Disposition::Expires { at_tick }) => {
                        w.u8(1).u8(2).u64(*at_tick);
                    }
                }
            }
        }
        match sink {
            Sink::Wire => {
                w.list(&self.external_ids, |w, x| {
                    w.str(&x.system);
                    x.id.encode(w);
                });
            }
            Sink::Plain { key, failed } => {
                // External ids are sorted by salted `field_digest` on the wire,
                // so a retry with fresh salts can swap two ids in the same
                // system. Sort opened ids by `(system, plaintext, subject)` so
                // semantic retry equivalence is salt-independent (plan §4.9).
                let mut opened = Vec::with_capacity(self.external_ids.len());
                for x in &self.external_ids {
                    match x.id.open(key, MAX_EXTERNAL_ID_BYTES) {
                        Ok(value) => opened.push((x.system.as_str(), value, x.id.subject_ref())),
                        Err(err) => {
                            if failed.is_none() {
                                *failed = Some(err);
                            }
                        }
                    }
                }
                opened.sort();
                w.list(&opened, |w, (system, value, subject)| {
                    w.str(system);
                    w.u8(1).opt(subject.as_ref(), |w, s| {
                        w.u128(s.0);
                    });
                    value.write_canonical(w);
                });
            }
        }
        w.list(&self.tags, |w, t| {
            w.str(&t.key);
            sink.erasable(w, &t.value, MAX_TAG_BYTES_VALUE + 1);
        });
        if self.schema_minor >= EXTENSIONS_MINOR {
            w.list(&self.extensions, |w, (tag, bytes)| {
                let opened = sink.opened_claim(*tag, bytes);
                w.u16(*tag).bytes(opened.as_deref().unwrap_or(bytes));
            });
        }
    }

    #[cfg(test)]
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Self::decode_versioned(r).map(|(payload, _, _)| payload)
    }

    fn decode_versioned(r: &mut Reader<'_>) -> Result<(Self, u16, Option<DateDay>), DecodeError> {
        let major = r.u16("schema_major")?;
        if major != SCHEMA_MAJOR && major != SCHEMA_MAJOR_SCOPE_AWARE {
            return Err(r.invalid("schema_major"));
        }
        let schema_minor = r.u16("schema_minor")?;
        let book_id = Id128(r.fixed("book_id")?);
        let branch_id = Id128(r.fixed("branch_id")?);
        let class = EntryClass(r.u16("class")?);
        let (effective_date, v2_posting_date) = if major == SCHEMA_MAJOR_SCOPE_AWARE {
            let opt_day = r.opt("effective_date", |r| decode_day(r, "effective_date"))?;
            (opt_day.unwrap_or(DateDay(0)), opt_day)
        } else {
            (decode_day(r, "effective_date")?, None)
        };
        let document_date = r.opt("document_date", |r| decode_day(r, "document_date"))?;
        let description = Erasable::decode(r, MAX_DESCRIPTION_BYTES)?;
        let effective_period = r.opt("effective_period", PeriodRef::decode)?;
        let legs = r.list(MAX_LEGS_PER_ENTRY, "legs", LegPayload::decode)?;
        let control = r.opt("control", ControlPayload::decode)?;
        let unit_totals = r.list(MAX_LEGS_PER_ENTRY, "unit_totals", |r| {
            Ok(UnitTotal {
                unit_id: r.u32("unit_totals.unit_id")?,
                debits: r.i128("unit_totals.debits")?,
                credits: r.i128("unit_totals.credits")?,
            })
        })?;
        let base_totals = r.opt("base_totals", |r| {
            Ok(BaseTotals {
                unit_id: r.u32("base_totals.unit_id")?,
                debits: r.i128("base_totals.debits")?,
                credits: r.i128("base_totals.credits")?,
                fx_law_oid: decode_oid(r, "base_totals.fx_law_oid")?,
                rate_doc_oids: r.list(MAX_RATE_DOCS, "base_totals.rate_doc_oids", |r| {
                    decode_oid(r, "base_totals.rate_doc_oid")
                })?,
                residual: r.opt("base_totals.residual", |r| {
                    Ok(Residual {
                        leg_ordinal: r.u16("residual.leg_ordinal")?,
                        amount: decode_amount(r)?,
                    })
                })?,
            })
        })?;
        let idempotency_key = r
            .bytes(MAX_IDEMPOTENCY_KEY_BYTES, "idempotency_key")?
            .to_vec();
        let origin = EntryOrigin::decode(r)?;
        let principal_ref = VId(r.u128("principal_ref")?);
        let session_ref = r.opt("session_ref", |r| r.u128("session_ref").map(VId))?;
        let evidence = r.list(MAX_EVIDENCE_PER_ENTRY, "evidence", |r| {
            Ok(EvidenceRef {
                document_oid: decode_oid(r, "evidence.document_oid")?,
                doc_commit: r.fixed("evidence.doc_commit")?,
                role: r.u8("evidence.role")?,
            })
        })?;
        let supersession = r.list(MAX_SUPERSESSION_PER_ENTRY, "supersession", |r| {
            let target = EntryRef::decode(r)?;
            let k = r.u8("supersession.kind")?;
            let kind =
                SupersessionKind::from_u8(k).ok_or_else(|| r.bad_tag("supersession.kind", k))?;
            Ok(Supersession {
                target,
                kind,
                reason_code: r.u16("supersession.reason_code")?,
            })
        })?;
        let pending = r.opt("pending", |r| {
            Ok(Pending {
                timeout_ns: r.opt("pending.timeout_ns", |r| r.u64("pending.timeout_ns"))?,
                resolution_of: r.opt("pending.resolution_of", EntryRef::decode)?,
                disposition: r.opt("pending.disposition", |r| {
                    Ok(match r.u8("disposition.tag")? {
                        3 => Disposition::Posts {
                            source_ordinals: r.list(
                                MAX_LEGS_PER_ENTRY,
                                "disposition.source_ordinals",
                                |r| r.u16("disposition.source_ordinal"),
                            )?,
                        },
                        // The retired `posted_legs` representation: no kernel
                        // ever admitted it, so it is refused rather than read.
                        0 => {
                            return Err(r.bad_tag(
                                "disposition.tag (retired posted_legs representation)",
                                0,
                            ));
                        }
                        1 => Disposition::Voids,
                        2 => Disposition::Expires {
                            at_tick: r.u64("disposition.at_tick")?,
                        },
                        t => return Err(r.bad_tag("disposition.tag", t)),
                    })
                })?,
            })
        })?;
        let external_ids = r.list(MAX_EXTERNAL_IDS, "external_ids", |r| {
            Ok(ExternalId {
                system: r.str(MAX_SYSTEM_BYTES, "external_ids.system")?.to_string(),
                id: Erasable::decode(r, MAX_EXTERNAL_ID_BYTES)?,
            })
        })?;
        let tags = r.list(MAX_TAGS, "tags", |r| {
            Ok(Tag {
                key: r.str(MAX_TAG_KEY_BYTES, "tags.key")?.to_string(),
                value: Erasable::decode(r, MAX_TAG_BYTES_VALUE + 1)?,
            })
        })?;
        // Minor 0 bytes end at `tags`; the extension block exists from minor 1.
        let extensions = if schema_minor >= EXTENSIONS_MINOR {
            r.list(MAX_EXTENSIONS, "extensions", |r| {
                Ok((
                    r.u16("extension.tag")?,
                    r.bytes(MAX_EXTENSION_BYTES, "extension.bytes")?.to_vec(),
                ))
            })?
        } else {
            Vec::new()
        };
        Ok((
            Self {
                schema_minor,
                book_id,
                branch_id,
                class,
                effective_date,
                document_date,
                description,
                effective_period,
                legs,
                control,
                unit_totals,
                base_totals,
                idempotency_key,
                origin,
                principal_ref,
                session_ref,
                evidence,
                supersession,
                pending,
                external_ids,
                tags,
                extensions,
            },
            major,
            v2_posting_date,
        ))
    }

    /// The canonical proposal bytes (validated first, schema major 1).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EntryError> {
        self.validate()?;
        let mut w = Writer::with_capacity(512);
        self.encode_into(&mut w, &mut Sink::Wire, SCHEMA_MAJOR, None);
        Ok(w.finish()?)
    }

    /// The canonical scope-aware proposal bytes at [`SCHEMA_MAJOR_SCOPE_AWARE`]
    /// (schema major 2): encodes `posting_date` as `opt(DateDay)` after validating
    /// Book/Period scope rules (`fa-0hs4.18`).
    pub fn canonical_bytes_v2(&self, posting_date: Option<DateDay>) -> Result<Vec<u8>, EntryError> {
        self.validate_scope_v2(posting_date)?;
        let mut w = Writer::with_capacity(512);
        self.encode_into(
            &mut w,
            &mut Sink::Wire,
            SCHEMA_MAJOR_SCOPE_AWARE,
            posting_date,
        );
        Ok(w.finish()?)
    }

    /// `BLAKE3("fa:entry-proposal:v1" ‖ canonical(proposal))` (schema major 1).
    pub fn proposal_digest(&self) -> Result<[u8; 32], EntryError> {
        Ok(proposal_digest_of(&self.canonical_bytes()?))
    }

    /// `BLAKE3("fa:entry-proposal:v1" ‖ canonical_v2(proposal))` (schema major 2;
    /// domain-separated from major 1 by the leading `schema_major = 2` prefix).
    pub fn proposal_digest_v2(
        &self,
        posting_date: Option<DateDay>,
    ) -> Result<[u8; 32], EntryError> {
        Ok(proposal_digest_of(&self.canonical_bytes_v2(posting_date)?))
    }

    /// The private semantic transcript digest: the proposal encoded with
    /// every erasable field opened under `key` and written as plaintext.
    /// Computed in memory for retry decisions only; never persisted or
    /// logged. Fails with [`EntryError::Sealed`] when any field cannot be
    /// opened, in which case equivalence is not claimed.
    pub fn semantic_digest(&self, key: &SealKey) -> Result<[u8; 32], EntryError> {
        self.validate()?;
        let mut w = Writer::with_capacity(512);
        let mut sink = Sink::Plain { key, failed: None };
        self.encode_into(&mut w, &mut sink, SCHEMA_MAJOR, None);
        if let Sink::Plain {
            failed: Some(e), ..
        } = sink
        {
            return Err(EntryError::Sealed(e));
        }
        let bytes = w.finish()?;
        let mut h = Hasher::new();
        h.update(SEMANTIC_DIGEST_DOMAIN);
        h.update(&bytes);
        Ok(h.finalize().0)
    }

    /// Scope-aware v2 variant of [`Self::semantic_digest`].
    pub fn semantic_digest_v2(
        &self,
        posting_date: Option<DateDay>,
        key: &SealKey,
    ) -> Result<[u8; 32], EntryError> {
        self.validate_scope_v2(posting_date)?;
        let mut w = Writer::with_capacity(512);
        let mut sink = Sink::Plain { key, failed: None };
        self.encode_into(&mut w, &mut sink, SCHEMA_MAJOR_SCOPE_AWARE, posting_date);
        if let Sink::Plain {
            failed: Some(e), ..
        } = sink
        {
            return Err(EntryError::Sealed(e));
        }
        let bytes = w.finish()?;
        let mut h = Hasher::new();
        h.update(SEMANTIC_DIGEST_DOMAIN);
        h.update(&bytes);
        Ok(h.finalize().0)
    }

    /// Compute the private semantic transcript digest at a specific durable
    /// schema major (`SCHEMA_MAJOR` or `SCHEMA_MAJOR_SCOPE_AWARE`) so retries
    /// across historical v1 and new v2 control writers can compare semantic
    /// identity without rewriting history (`fa-0hs4.18`).
    pub fn semantic_digest_for_major(
        &self,
        major: u16,
        posting_date: Option<DateDay>,
        key: &SealKey,
    ) -> Result<[u8; 32], EntryError> {
        if major == SCHEMA_MAJOR_SCOPE_AWARE {
            self.semantic_digest_v2(posting_date, key)
        } else {
            self.semantic_digest(key)
        }
    }

    /// Bind the envelope — the dry-run plan certificate (if any) and the
    /// approval transcript — and produce the committed entry. Every new
    /// entry is sealed here, so a schema minor this build does not know is
    /// refused here as well as at admission (fa-hoi5).
    pub fn seal(
        self,
        approvals: Vec<ApprovalRef>,
        plan_certificate: Option<Oid>,
    ) -> Result<Entry, EntryError> {
        self.check_writer_minor()?;
        self.seal_unchecked(approvals, plan_certificate)
    }

    /// Seal a scope-aware entry at [`SCHEMA_MAJOR_SCOPE_AWARE`] (v2): Book-scoped
    /// controls seal with `posting_date = None` (zero fabricated date bytes on the
    /// wire); Period-scoped entries require `Some(posting_date)` (`fa-0hs4.18`).
    pub fn seal_v2(
        mut self,
        posting_date: Option<DateDay>,
        approvals: Vec<ApprovalRef>,
        plan_certificate: Option<Oid>,
    ) -> Result<Entry, EntryError> {
        self.check_writer_minor()?;
        let proposal_bytes = self.canonical_bytes_v2(posting_date)?;
        if approvals.len() > MAX_APPROVALS {
            return Err(invalid("approvals", "exceeds max_approvals"));
        }
        let proposal_digest = proposal_digest_of(&proposal_bytes);
        let envelope_bytes = encode_envelope(plan_certificate.as_ref(), &approvals)?;
        let entry_digest = entry_digest_of(&proposal_digest, &envelope_bytes);
        let total = proposal_bytes.len() + envelope_bytes.len() + 64;
        if total > MAX_ENTRY_BYTES {
            return Err(EntryError::TooLarge {
                bytes: total,
                max: MAX_ENTRY_BYTES,
            });
        }
        self.effective_date = posting_date.unwrap_or(DateDay(0));
        Ok(Entry {
            proposal: self,
            plan_certificate,
            approvals,
            proposal_digest,
            entry_digest,
            schema_major: SCHEMA_MAJOR_SCOPE_AWARE,
            posting_date,
        })
    }

    /// [`Self::seal`] without the writer-minor check: how a newer writer's
    /// entry is built for this module's own decode tests.
    fn seal_unchecked(
        self,
        approvals: Vec<ApprovalRef>,
        plan_certificate: Option<Oid>,
    ) -> Result<Entry, EntryError> {
        let proposal_bytes = self.canonical_bytes()?;
        if approvals.len() > MAX_APPROVALS {
            return Err(invalid("approvals", "exceeds max_approvals"));
        }
        let proposal_digest = proposal_digest_of(&proposal_bytes);
        let envelope_bytes = encode_envelope(plan_certificate.as_ref(), &approvals)?;
        let entry_digest = entry_digest_of(&proposal_digest, &envelope_bytes);
        let total = proposal_bytes.len() + envelope_bytes.len() + 64;
        if total > MAX_ENTRY_BYTES {
            return Err(EntryError::TooLarge {
                bytes: total,
                max: MAX_ENTRY_BYTES,
            });
        }
        let posting_date = match self.resolved_scope()? {
            EntryScope::Period => Some(self.effective_date),
            EntryScope::Book => None,
        };
        Ok(Entry {
            proposal: self,
            plan_certificate,
            approvals,
            proposal_digest,
            entry_digest,
            schema_major: SCHEMA_MAJOR,
            posting_date,
        })
    }

    /// Bind a case adjustment or its rehearsal template to its historical
    /// error period. This changes the proposal digest and its approvals.
    pub fn with_prior_period_adjustment(
        &mut self,
        relates_to: &PeriodRef,
    ) -> Result<(), EncodeError> {
        let bytes = PriorPeriodAdjustment {
            relates_to: relates_to.clone(),
        }
        .encode()?;
        self.schema_minor = self.schema_minor.max(PRIOR_PERIOD_ADJUSTMENT_SCHEMA_MINOR);
        match self
            .extensions
            .binary_search_by_key(&PRIOR_PERIOD_ADJUSTMENT_EXTENSION, |(tag, _)| *tag)
        {
            Ok(index) => self.extensions[index].1 = bytes,
            Err(index) => self
                .extensions
                .insert(index, (PRIOR_PERIOD_ADJUSTMENT_EXTENSION, bytes)),
        }
        Ok(())
    }

    /// Read the retained source period without inferring one for legacy
    /// entries that predate the extension.
    pub fn prior_period_adjustment(&self) -> Result<Option<PriorPeriodAdjustment>, DecodeError> {
        self.extensions
            .iter()
            .find(|(tag, _)| *tag == PRIOR_PERIOD_ADJUSTMENT_EXTENSION)
            .map(|(_, bytes)| PriorPeriodAdjustment::decode(bytes))
            .transpose()
    }

    /// Bind every cash, applying and reason-typed difference leg before
    /// sealing. Kernel admission checks the base unit and exact monetary law.
    pub fn set_application_terms(
        &mut self,
        terms: &crate::ApplicationTerms,
    ) -> Result<(), EntryError> {
        terms.validate_shape(self.legs.len())?;
        let bytes = terms.encode()?;
        self.schema_minor = self.schema_minor.max(APPLICATION_TERMS_SCHEMA_MINOR);
        match self
            .extensions
            .binary_search_by_key(&APPLICATION_TERMS_EXTENSION, |(tag, _)| *tag)
        {
            Ok(index) => self.extensions[index].1 = bytes,
            Err(index) => self
                .extensions
                .insert(index, (APPLICATION_TERMS_EXTENSION, bytes)),
        }
        Ok(())
    }

    pub fn application_terms(&self) -> Result<Option<crate::ApplicationTerms>, EntryError> {
        self.extensions
            .iter()
            .find(|(tag, _)| *tag == APPLICATION_TERMS_EXTENSION)
            .map(|(_, bytes)| crate::ApplicationTerms::decode(bytes).map_err(EntryError::from))
            .transpose()
    }

    /// Bind complete reciprocal leg pairs before sealing or approval.
    pub fn set_intercompany_pairs(
        &mut self,
        pairs: &crate::IntercompanyPairs,
    ) -> Result<(), EntryError> {
        pairs.validate_shape(self.legs.len())?;
        let bytes = pairs.encode()?;
        self.schema_minor = self.schema_minor.max(INTERCOMPANY_PAIRS_SCHEMA_MINOR);
        match self
            .extensions
            .binary_search_by_key(&INTERCOMPANY_PAIRS_EXTENSION, |(tag, _)| *tag)
        {
            Ok(index) => self.extensions[index].1 = bytes,
            Err(index) => self
                .extensions
                .insert(index, (INTERCOMPANY_PAIRS_EXTENSION, bytes)),
        }
        Ok(())
    }

    pub fn intercompany_pairs(&self) -> Result<Option<crate::IntercompanyPairs>, EntryError> {
        self.extensions
            .iter()
            .find(|(tag, _)| *tag == INTERCOMPANY_PAIRS_EXTENSION)
            .map(|(_, bytes)| crate::IntercompanyPairs::decode(bytes).map_err(EntryError::from))
            .transpose()
    }

    pub fn set_fx_settlement_terms(
        &mut self,
        terms: &crate::FxSettlementTerms,
    ) -> Result<(), EntryError> {
        terms.validate_shape(self.legs.len())?;
        let bytes = terms.encode()?;
        self.schema_minor = self.schema_minor.max(FX_SETTLEMENT_TERMS_SCHEMA_MINOR);
        match self
            .extensions
            .binary_search_by_key(&FX_SETTLEMENT_TERMS_EXTENSION, |(tag, _)| *tag)
        {
            Ok(index) => self.extensions[index].1 = bytes,
            Err(index) => self
                .extensions
                .insert(index, (FX_SETTLEMENT_TERMS_EXTENSION, bytes)),
        }
        Ok(())
    }

    pub fn fx_settlement_terms(&self) -> Result<Option<crate::FxSettlementTerms>, EntryError> {
        self.extensions
            .iter()
            .find(|(tag, _)| *tag == FX_SETTLEMENT_TERMS_EXTENSION)
            .map(|(_, bytes)| crate::FxSettlementTerms::decode(bytes).map_err(EntryError::from))
            .transpose()
    }

    /// Attach the complete intrinsic lot-disposal inputs before sealing the
    /// proposal. Accounting admission reproduces the derived settlement legs.
    pub fn set_lot_disposal_basis(
        &mut self,
        basis: &crate::LotDisposalBasis,
    ) -> Result<(), EntryError> {
        let bytes = basis.encode()?;
        crate::LotDisposalBasis::decode(&bytes)?;
        self.schema_minor = self.schema_minor.max(LOT_DISPOSAL_SCHEMA_MINOR);
        match self
            .extensions
            .binary_search_by_key(&LOT_DISPOSAL_EXTENSION, |(tag, _)| *tag)
        {
            Ok(index) => self.extensions[index].1 = bytes,
            Err(index) => self
                .extensions
                .insert(index, (LOT_DISPOSAL_EXTENSION, bytes)),
        }
        Ok(())
    }

    pub fn lot_disposal_basis(&self) -> Result<Option<crate::LotDisposalBasis>, EntryError> {
        self.extensions
            .iter()
            .find(|(tag, _)| *tag == LOT_DISPOSAL_EXTENSION)
            .map(|(_, bytes)| crate::LotDisposalBasis::decode(bytes).map_err(EntryError::from))
            .transpose()
    }

    /// Bind a cumulative charge to its immutable acquisition schedule and
    /// observed journal prefix. Native admission reproduces every amount.
    pub fn set_asset_charge_basis(
        &mut self,
        basis: &crate::AssetChargeBasis,
    ) -> Result<(), EntryError> {
        let bytes = basis.encode()?;
        crate::AssetChargeBasis::decode(&bytes)?;
        self.schema_minor = self.schema_minor.max(ASSET_CHARGE_SCHEMA_MINOR);
        match self
            .extensions
            .binary_search_by_key(&ASSET_CHARGE_EXTENSION, |(tag, _)| *tag)
        {
            Ok(index) => self.extensions[index].1 = bytes,
            Err(index) => self
                .extensions
                .insert(index, (ASSET_CHARGE_EXTENSION, bytes)),
        }
        Ok(())
    }

    pub fn asset_charge_basis(&self) -> Result<Option<crate::AssetChargeBasis>, EntryError> {
        self.extensions
            .iter()
            .find(|(tag, _)| *tag == ASSET_CHARGE_EXTENSION)
            .map(|(_, bytes)| crate::AssetChargeBasis::decode(bytes).map_err(EntryError::from))
            .transpose()
    }

    /// Bind a fixed-asset disposal (full, partial, scrap, or trade-in) to its
    /// immutable schedule and observed journal prefix (`fa-r8zg.40`).
    pub fn set_asset_disposal(
        &mut self,
        spec: &crate::AssetDisposalSpec,
    ) -> Result<(), EntryError> {
        let bytes = spec.encode()?;
        crate::AssetDisposalSpec::decode(&bytes)?;
        self.schema_minor = self.schema_minor.max(ASSET_CHARGE_SCHEMA_MINOR);
        match self
            .extensions
            .binary_search_by_key(&ASSET_DISPOSAL_EXTENSION, |(tag, _)| *tag)
        {
            Ok(index) => self.extensions[index].1 = bytes,
            Err(index) => self
                .extensions
                .insert(index, (ASSET_DISPOSAL_EXTENSION, bytes)),
        }
        Ok(())
    }

    pub fn asset_disposal(&self) -> Result<Option<crate::AssetDisposalSpec>, EntryError> {
        self.extensions
            .iter()
            .find(|(tag, _)| *tag == ASSET_DISPOSAL_EXTENSION)
            .map(|(_, bytes)| crate::AssetDisposalSpec::decode(bytes).map_err(EntryError::from))
            .transpose()
    }

    /// Bind a fixed-asset impairment or IFRS impairment reversal to its
    /// immutable schedule, framework, and memo document (`fa-r8zg.40`).
    pub fn set_asset_impairment(
        &mut self,
        spec: &crate::AssetImpairmentSpec,
    ) -> Result<(), EntryError> {
        let bytes = spec.encode()?;
        crate::AssetImpairmentSpec::decode(&bytes)?;
        self.schema_minor = self.schema_minor.max(ASSET_CHARGE_SCHEMA_MINOR);
        match self
            .extensions
            .binary_search_by_key(&ASSET_IMPAIRMENT_EXTENSION, |(tag, _)| *tag)
        {
            Ok(index) => self.extensions[index].1 = bytes,
            Err(index) => self
                .extensions
                .insert(index, (ASSET_IMPAIRMENT_EXTENSION, bytes)),
        }
        Ok(())
    }

    pub fn asset_impairment(&self) -> Result<Option<crate::AssetImpairmentSpec>, EntryError> {
        self.extensions
            .iter()
            .find(|(tag, _)| *tag == ASSET_IMPAIRMENT_EXTENSION)
            .map(|(_, bytes)| crate::AssetImpairmentSpec::decode(bytes).map_err(EntryError::from))
            .transpose()
    }

    /// Attach or replace a document-number / rule-derivation claim extension
    /// (`DOCUMENT_CLAIM_EXTENSION = 48`, `fa-r8zg.38`).
    pub fn set_document_claim(
        &mut self,
        claim: &crate::DocumentClaimExtension,
    ) -> Result<(), EntryError> {
        let bytes = claim.encode()?;
        crate::DocumentClaimExtension::decode(&bytes)?;
        self.schema_minor = self.schema_minor.max(EXTENSIONS_MINOR);
        match self
            .extensions
            .binary_search_by_key(&DOCUMENT_CLAIM_EXTENSION, |(tag, _)| *tag)
        {
            Ok(index) => self.extensions[index].1 = bytes,
            Err(index) => self
                .extensions
                .insert(index, (DOCUMENT_CLAIM_EXTENSION, bytes)),
        }
        Ok(())
    }

    pub fn document_claim(&self) -> Result<Option<crate::DocumentClaimExtension>, EntryError> {
        self.extensions
            .iter()
            .find(|(tag, _)| *tag == DOCUMENT_CLAIM_EXTENSION)
            .map(|(_, bytes)| {
                crate::DocumentClaimExtension::decode(bytes).map_err(EntryError::from)
            })
            .transpose()
    }

    /// Whether an extension changes or computes something, beyond describing
    /// the entry ([`DESCRIPTIVE_EXTENSIONS`]).
    ///
    /// A rule that needs an ordinary source entry (the purchase behind an
    /// asset schedule, an invoice settled in its own draft) asks this. It
    /// never asks for an empty extension list, because invoices and bills
    /// name their document and often their due date.
    #[must_use]
    pub fn has_effect_extension(&self) -> bool {
        self.extensions
            .iter()
            .any(|(tag, _)| !DESCRIPTIVE_EXTENSIONS.contains(tag))
    }

    /// Attach or replace the REA `Event` citation (`EVENT_REF_EXTENSION = 6`:
    /// `event_vid: u128 LE ‖ event_digest: [u8; 32]`, 48 bytes).
    pub fn with_event_ref(&mut self, event_vid: VId, event_digest: [u8; 32]) {
        self.schema_minor = self.schema_minor.max(EXTENSIONS_MINOR);
        let mut bytes = Vec::with_capacity(48);
        bytes.extend_from_slice(&event_vid.0.to_le_bytes());
        bytes.extend_from_slice(&event_digest);
        match self
            .extensions
            .binary_search_by_key(&EVENT_REF_EXTENSION, |(t, _)| *t)
        {
            Ok(i) => self.extensions[i].1 = bytes,
            Err(i) => self.extensions.insert(i, (EVENT_REF_EXTENSION, bytes)),
        }
    }

    /// Return the REA `Event` cited by this proposal, if any:
    /// - `(event_vid, Some(event_digest))` when `EVENT_REF_EXTENSION` (tag 6) is present;
    /// - `(event_ref, None)` when `origin` is `EntryOrigin::Rule { event_ref, .. }` and tag 6 is absent.
    #[must_use]
    pub fn cited_event(&self) -> Option<(VId, Option<[u8; 32]>)> {
        if let Some((_, bytes)) = self
            .extensions
            .iter()
            .find(|(t, _)| *t == EVENT_REF_EXTENSION)
            && bytes.len() == 48
        {
            let mut vid_bytes = [0u8; 16];
            vid_bytes.copy_from_slice(&bytes[..16]);
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&bytes[16..48]);
            return Some((VId(u128::from_le_bytes(vid_bytes)), Some(digest)));
        }
        if let EntryOrigin::Rule { event_ref, .. } = &self.origin {
            return Some((*event_ref, None));
        }
        None
    }
}

fn proposal_digest_of(proposal_bytes: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(PROPOSAL_DIGEST_DOMAIN);
    h.update(proposal_bytes);
    h.finalize().0
}

fn entry_digest_of(proposal_digest: &[u8; 32], envelope_bytes: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(ENTRY_DIGEST_DOMAIN);
    h.update(proposal_digest);
    h.update(envelope_bytes);
    h.finalize().0
}

/// `opt(plan_certificate_oid) ‖ list(approvals)`.
fn encode_envelope(
    plan_certificate: Option<&Oid>,
    approvals: &[ApprovalRef],
) -> Result<Vec<u8>, EncodeError> {
    let mut w = Writer::with_capacity(1 + 32 + 4 + approvals.len() * 48);
    w.opt(plan_certificate, encode_oid)
        .list(approvals, |w, a| a.encode(w));
    w.finish()
}

// ---------------------------------------------------------------------------
// The committed envelope
// ---------------------------------------------------------------------------

/// `proposal ‖ opt(plan_certificate_oid) ‖ approvals ‖ proposal_digest ‖ entry_digest`
/// on the wire. Only [`EntryPayload::seal`] and [`Entry::decode`] construct
/// one, so the digests always match the fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub proposal: EntryPayload,
    /// The dry-run certificate this entry was committed under, if any
    /// (Appendix A construction order: it is built over `proposal_digest`).
    pub plan_certificate: Option<Oid>,
    pub approvals: Vec<ApprovalRef>,
    pub proposal_digest: [u8; 32],
    pub entry_digest: [u8; 32],
    schema_major: u16,
    posting_date: Option<DateDay>,
}

impl Entry {
    /// Durable entry format major (`1` for legacy v1 entries, `2` for scope-aware
    /// v2 entries with positional optional posting dates; `fa-0hs4.18`).
    #[must_use]
    pub fn schema_major(&self) -> u16 {
        self.schema_major
    }

    /// Resolved Book or Period scope of this entry.
    pub fn scope(&self) -> Result<EntryScope, EntryError> {
        self.proposal.resolved_scope()
    }

    /// Proven posting date of this entry: `Some(day)` for Period-scoped entries
    /// (v1 or v2), and `None` for Book-scoped controls (both v2 undated controls
    /// and historical v1 Book controls, whose legacy container scalar is never
    /// reinterpreted as a proven posting date or applicability date).
    #[must_use]
    pub fn posting_date(&self) -> Option<DateDay> {
        self.posting_date
    }

    /// Whether this entry is a historical v1 Book-scoped control carrying a
    /// legacy v1 container date that is preserved verbatim in bytes/digests but
    /// excluded from proven posting-date semantics.
    #[must_use]
    pub fn has_legacy_v1_control_date(&self) -> bool {
        self.schema_major == SCHEMA_MAJOR && self.proposal.class.is_book_scoped_control()
    }

    /// Canonical proposal bytes matching this entry's durable schema major
    /// (major 1 or scope-aware major 2).
    pub fn proposal_bytes(&self) -> Result<Vec<u8>, EntryError> {
        if self.schema_major == SCHEMA_MAJOR_SCOPE_AWARE {
            self.proposal.canonical_bytes_v2(self.posting_date)
        } else {
            self.proposal.canonical_bytes()
        }
    }

    /// Private semantic transcript digest computed at this stored entry's exact
    /// durable schema major (`1` or `2`).
    pub fn semantic_digest_for_stored(&self, key: &SealKey) -> Result<[u8; 32], EntryError> {
        self.proposal
            .semantic_digest_for_major(self.schema_major, self.posting_date, key)
    }

    /// The `_fa_payload` bytes (preserving the entry's exact durable major).
    pub fn encode(&self) -> Result<Vec<u8>, EntryError> {
        let mut bytes = self.proposal_bytes()?;
        bytes.extend_from_slice(&encode_envelope(
            self.plan_certificate.as_ref(),
            &self.approvals,
        )?);
        bytes.extend_from_slice(&self.proposal_digest);
        bytes.extend_from_slice(&self.entry_digest);
        Ok(bytes)
    }

    /// Decode and verify: structure, scope rules (for v2), both digests, no trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, EntryError> {
        if bytes.len() > MAX_ENTRY_BYTES {
            return Err(EntryError::TooLarge {
                bytes: bytes.len(),
                max: MAX_ENTRY_BYTES,
            });
        }
        let mut r = Reader::new(bytes);
        let (proposal, schema_major, v2_posting_date) = EntryPayload::decode_versioned(&mut r)?;
        let proposal_end = r.offset();
        let plan_certificate = r.opt("plan_certificate_oid", |r| {
            decode_oid(r, "plan_certificate_oid")
        })?;
        let approvals = r.list(MAX_APPROVALS, "approvals", ApprovalRef::decode)?;
        let envelope_end = r.offset();
        let proposal_digest: [u8; 32] = r.fixed("proposal_digest")?;
        let entry_digest: [u8; 32] = r.fixed("entry_digest")?;
        r.finish()?;
        let posting_date = if schema_major == SCHEMA_MAJOR_SCOPE_AWARE {
            proposal.validate_scope_v2(v2_posting_date)?;
            v2_posting_date
        } else {
            proposal.validate()?;
            match proposal.resolved_scope()? {
                EntryScope::Period => Some(proposal.effective_date),
                EntryScope::Book => None,
            }
        };
        if proposal_digest_of(&bytes[..proposal_end]) != proposal_digest {
            return Err(EntryError::DigestMismatch {
                which: "proposal_digest",
            });
        }
        if entry_digest_of(&proposal_digest, &bytes[proposal_end..envelope_end]) != entry_digest {
            return Err(EntryError::DigestMismatch {
                which: "entry_digest",
            });
        }
        Ok(Self {
            proposal,
            plan_certificate,
            approvals,
            proposal_digest,
            entry_digest,
            schema_major,
            posting_date,
        })
    }

    #[must_use]
    pub fn entry_ref(&self, vid: VId) -> EntryRef {
        EntryRef {
            vid,
            entry_digest: self.entry_digest,
        }
    }
}

#[cfg(test)]
mod tests;
